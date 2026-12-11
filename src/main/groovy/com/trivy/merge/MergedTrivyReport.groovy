package com.trivy.merge

import groovy.json.JsonOutput
import groovy.transform.CompileStatic

/**
 * The merged, fully serializable representation of N Trivy JSON reports.
 *
 * <ul>
 *   <li>{@link #filter(Severity)} returns a new {@code MergedTrivyReport}
 *       containing only findings with severity &gt;= the given threshold.</li>
 *   <li>{@link #toJson()} / {@link #writeJson(File)} export the merged model.</li>
 *   <li>{@link #toBytes()} / {@link #writeBinary(File)} round-trip via Java serialization.</li>
 * </ul>
 */
@CompileStatic
class MergedTrivyReport implements Serializable {

    private static final long serialVersionUID = 1L

    /** Schema version of the trivy reports that were merged. */
    String schemaVersion
    /** All merged targets (deduplicated by name+type). */
    List<ScanTarget> targets = []
    /** Names of the source report files, in merge order. */
    List<String> sourceReports = []

    /** Flat view of every vulnerability across all targets (live list). */
    List<Vulnerability> getAllVulnerabilities() {
        targets.collectMany { it.vulnerabilities }
    }

    /** Globally sorted flat view of every finding (severity DESC, CVSS DESC, CVE ASC). */
    List<Vulnerability> getSortedVulnerabilities() {
        List<Vulnerability> all = new ArrayList<Vulnerability>(allVulnerabilities)
        Collections.sort(all)
        all
    }

    int getTotalVulnerabilityCount() {
        targets.sum(0) { ScanTarget t -> t.vulnerabilities.size() } as int
    }

    /** Count of findings per severity across the whole merged report. */
    Map<Severity, Integer> countBySeverity() {
        Severity.values().collectEntries { sev ->
            [(sev): (int) allVulnerabilities.count { it.severity == sev }]
        }
    }

    /**
     * Filtration by CVE severity: keeps findings whose severity is at least
     * {@code minSeverity} (e.g. filter(Severity.HIGH) keeps HIGH and CRITICAL).
     * Targets left without findings are dropped. Returns a NEW report; this one is untouched.
     */
    MergedTrivyReport filter(Severity minSeverity) {
        filter(minSeverity, null)
    }

    /**
     * Range filtration: keeps findings with minSeverity <= severity <= maxSeverity.
     * Pass {@code null} for maxSeverity to keep everything at/above minSeverity.
     */
    MergedTrivyReport filter(Severity minSeverity, Severity maxSeverity) {
        assert minSeverity != null: 'minSeverity must not be null'
        MergedTrivyReport filtered = new MergedTrivyReport(
                schemaVersion: this.schemaVersion,
                sourceReports: new ArrayList<String>(this.sourceReports))
        this.targets.each { ScanTarget t ->
            List<Vulnerability> kept = t.vulnerabilities.findAll { Vulnerability v ->
                v.severity.rank >= minSeverity.rank &&
                        (maxSeverity == null || v.severity.rank <= maxSeverity.rank)
            }
            if (kept) {
                filtered.targets << new ScanTarget(name: t.name, type: t.type,
                        metadata: new LinkedHashMap(t.metadata), vulnerabilities: kept)
            }
        }
        filtered
    }

    /** Filter by an explicit set of severities (exact match, no ordering semantics). */
    MergedTrivyReport filterSeverities(Collection<Severity> severities) {
        Set<Integer> ranks = severities.collect { Severity s -> s.rank } as Set
        MergedTrivyReport filtered = new MergedTrivyReport(
                schemaVersion: this.schemaVersion,
                sourceReports: new ArrayList<String>(this.sourceReports))
        this.targets.each { ScanTarget t ->
            List<Vulnerability> kept = t.vulnerabilities.findAll { ranks.contains(it.severity.rank) }
            if (kept) {
                filtered.targets << new ScanTarget(name: t.name, type: t.type,
                        metadata: new LinkedHashMap(t.metadata), vulnerabilities: kept)
            }
        }
        filtered
    }

    /** Sorts every target's findings by natural order (severity DESC, CVSS DESC, CVE ASC). */
    MergedTrivyReport sorted() {
        targets.each { ScanTarget t ->
            List<Vulnerability> copy = new ArrayList<Vulnerability>(t.vulnerabilities)
            Collections.sort(copy)
            t.vulnerabilities = copy
        }
        this
    }

    // ------------------------------------------------------------------
    // Export / serialization
    // ------------------------------------------------------------------

    /** Trivy-compatible-ish JSON structure of the merged report. */
    Map toMap() {
        [
                SchemaVersion : schemaVersion,
                MergedFrom    : sourceReports,
                Results       : targets.collect { ScanTarget t ->
                    [
                            Target          : t.name,
                            Type            : t.type,
                            Vulnerabilities : t.vulnerabilities*.toMap()
                    ]
                }
        ]
    }

    String toJson(boolean pretty = true) {
        String json = JsonOutput.toJson(toMap())
        pretty ? JsonOutput.prettyPrint(json) : json
    }

    void writeJson(File file, boolean pretty = true) {
        file.text = toJson(pretty)
    }

    /** Serialize this object graph to bytes (java.io.Serializable). */
    byte[] toBytes() {
        ByteArrayOutputStream bos = new ByteArrayOutputStream()
        new ObjectOutputStream(bos).withCloseable { it.writeObject(this) }
        bos.toByteArray()
    }

    void writeBinary(File file) {
        file.withOutputStream { os -> new ObjectOutputStream(os).writeObject(this) }
    }

    /** Restore a merged report from previously serialized bytes. */
    static MergedTrivyReport fromBytes(byte[] data) {
        new ObjectInputStream(new ByteArrayInputStream(data)).withCloseable {
            (MergedTrivyReport) it.readObject()
        }
    }

    static MergedTrivyReport readBinary(File file) {
        file.withInputStream { is ->
            new ObjectInputStream(is).withCloseable { ois -> (MergedTrivyReport) ois.readObject() }
        } as MergedTrivyReport
    }

    @Override
    String toString() {
        "MergedTrivyReport(targets=${targets.size()}, vulnerabilities=${totalVulnerabilityCount}, " +
                "bySeverity=${countBySeverity().findAll { k, v -> v > 0 }.collectEntries { k, v -> [(k.name()): v] }})"
    }
}
