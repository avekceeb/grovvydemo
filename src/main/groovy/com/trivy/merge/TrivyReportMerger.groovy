package com.trivy.merge

import groovy.json.JsonSlurper
import groovy.transform.CompileStatic

/**
 * Entry point of the library: parses Trivy JSON reports
 * ({@code trivy image --format json -o report.json ...}) and merges any
 * number of them into a single {@link MergedTrivyReport}.
 *
 * Merge semantics:
 *  - Targets are deduplicated by (Target, Type); their findings are concatenated.
 *  - Duplicate findings (same CVE + package + installed/fixed version) are kept once;
 *    the copy with richer severity information wins.
 *  - Original target order is preserved.
 *
 * Usage:
 * <pre>
 *   def merger = new TrivyReportMerger()
 *   def merged = merger.mergeFiles(['report1.json', 'report2.json'])
 *   def highAndCritical = merged.filter(Severity.HIGH)
 *   highAndCritical.writeJson(new File('merged.json'))
 * </pre>
 */
@CompileStatic
class TrivyReportMerger {

    /** Merge a list of report files (paths or File objects). */
    MergedTrivyReport mergeFiles(Collection<? extends CharSequence> paths) {
        List<File> files = paths.collect { Object p ->
            File f = (p instanceof File) ? (File) p : new File(p.toString())
            if (!f.isFile()) throw new IllegalArgumentException("Trivy report not found: ${f}")
            f
        }
        List<InputStream> streams = files.collect { File f -> (InputStream) f.newInputStream() }
        mergeStreams(streams, files*.name)
    }

    /** Merge raw JSON strings. Names are optional, used for traceability only. */
    MergedTrivyReport mergeStrings(Map<String, String> nameToJson, Collection<String> jsons = null) {
        if (jsons != null) { // positional variant: mergeStrings(null, [json1, json2])
            Map<String, String> m = [:]
            jsons.eachWithIndex { String j, int i -> m['report-' + (i + 1) + '.json'] = j }
            nameToJson = m
        }
        assert nameToJson != null: 'no reports to merge'
        parseAll(nameToJson.collectEntries { String n, String json -> [(n): new ByteArrayInputStream(json.getBytes('UTF-8'))] })
    }

    /** Merge streams keyed by report name; closes each stream. */
    MergedTrivyReport mergeStreams(List<InputStream> streams, List<String> names) {
        assert streams.size() == names.size(): 'streams/names size mismatch'
        Map<String, InputStream> map = [:]
        names.eachWithIndex { String n, int i -> map[n] = streams[i] }
        parseAll(map)
    }

    private MergedTrivyReport parseAll(Map<String, InputStream> namedStreams) {
        MergedTrivyReport merged = new MergedTrivyReport()
        Map<String, ScanTarget> targetIndex = [:]       // "name|type" -> target
        Set<String> findingIndex = new HashSet<>()      // dedup key
        Map<String, Vulnerability> findingByKey = [:]   // for "richer copy wins"

        namedStreams.each { String reportName, InputStream stream ->
            Object parsed
            stream.withCloseable { s ->
                parsed = new JsonSlurper().parse(s)
            }
            Map report = coerceToMap(parsed)
            if (report == null) {
                throw new IllegalArgumentException("${reportName}: not a Trivy report object")
            }
            if (!merged.schemaVersion && report.SchemaVersion != null) {
                merged.schemaVersion = report.SchemaVersion.toString()
            }
            merged.sourceReports << reportName

            (report.Results ?: []).each { Object r ->
                Map result = coerceToMap(r)
                if (result == null) return
                String tName = (result.Target ?: '<unknown>').toString()
                String tType = (result.get('Class') ?: result.get('Type') ?: '<unknown>').toString()
                String key = "${tName}|${tType}"
                ScanTarget target = targetIndex[key]
                if (target == null) {
                    target = new ScanTarget(name: tName, type: tType)
                    targetIndex[key] = target
                    merged.targets << target
                }
                coerceToMap(result.Metadata)?.each { k, v -> target.metadata.putIfAbsent(k.toString(), v) }

                (result.Vulnerabilities ?: []).each { Object v ->
                    Map vuln = coerceToMap(v)
                    if (vuln == null) return
                    Vulnerability fv = toVulnerability(vuln, reportName)
                    String fk = "${fv.cveID}|${fv.pkgName}|${fv.installedVersion}|${fv.fixedVersion}"
                    if (findingIndex.add(fk)) {
                        findingByKey[fk] = fv
                        target.vulnerabilities << fv
                    } else {
                        // keep the copy that carries more information (higher severity rank / title)
                        Vulnerability existing = findingByKey[fk]
                        if (fv.severity.rank > existing.severity.rank ||
                                (fv.severity == existing.severity && !existing.title && fv.title)) {
                            Collections.replaceAll(target.vulnerabilities, existing, fv)
                            findingByKey[fk] = fv
                        }
                    }
                }
            }
        }
        merged
    }

    @SuppressWarnings('unchecked')
    private static Map coerceToMap(Object o) {
        (o instanceof Map) ? (Map) o : null
    }

    private static Vulnerability toVulnerability(Map v, String reportName) {
        Map<String, Double> cvss = [:]
        // Trivy nests CVSS as {"nvd": {"V3Score": 9.8, ...}, "redhat": {...}} -
        // extract one numeric score per source; tolerate flat number maps too.
        (v.CVSS instanceof Map ? (Map) v.CVSS : [:]).each { k, val ->
            if (val instanceof Number) {
                cvss[k.toString()] = ((Number) val).doubleValue()
            } else if (val instanceof Map) {
                Number n = ((Map) val).values().findAll { it instanceof Number }
                        .collect { (Number) it }.max()
                if (n != null) cvss[k.toString()] = n.doubleValue()
            }
        }
        List<String> refs = (v.References instanceof Collection) ?
                ((Collection) v.References).collect { it?.toString() }.findAll { it != null } : []

        new Vulnerability(
                cveID          : (v.VulnerabilityID ?: '').toString(),
                pkgName        : (v.PkgName ?: '').toString(),
                pkgPath        : (v.PkgPath ?: '')?.toString(),
                installedVersion: (v.InstalledVersion ?: '')?.toString(),
                fixedVersion   : (v.FixedVersion ?: '')?.toString(),
                status         : (v.Status ?: '')?.toString(),
                type           : (v.VulnType ?: v.Type ?: 'vulnerability').toString(),
                title          : (v.Title ?: '')?.toString(),
                description    : (v.Description ?: '')?.toString(),
                primaryURL     : (v.PrimaryURL ?: '')?.toString(),
                references     : refs,
                cvss           : cvss,
                severity       : Severity.parse(v.Severity?.toString()),
                sourceReport   : reportName
        )
    }
}
