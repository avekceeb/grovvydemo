package com.trivy.merge

/**
 * Self-contained test suite for the trivy-merge library.
 * Run with:  groovy -cp src/main/groovy src/test/groovy/com/trivy/merge/TrivyMergeTest.groovy
 */

int passed = 0, failed = 0
def check = { String name, Closure body ->
    try {
        body()
        println "  [PASS] ${name}"
        passed++
    } catch (Throwable t) {
        println "  [FAIL] ${name}: ${t}"
        failed++
    }
}
def assertEq = { actual, expected, String msg = '' ->
    assert actual == expected: "${msg} expected=${expected} actual=${actual}"
}

String report1 = '''
{ "SchemaVersion": 2,
  "Results": [
    { "Target": "img-a", "Class": "os-pkgs", "Type": "apk", "Vulnerabilities": [
        { "VulnerabilityID": "CVE-1", "PkgName": "pkga", "InstalledVersion": "1.0",
          "FixedVersion": "1.1", "Severity": "CRITICAL", "CVSS": {"nvd":{"V3Score":9.8}} },
        { "VulnerabilityID": "CVE-2", "PkgName": "pkgb", "InstalledVersion": "2.0", "Severity": "LOW" },
        { "VulnerabilityID": "CVE-3", "PkgName": "pkgc", "InstalledVersion": "3.0", "Severity": "HIGH" } ] } ] }
'''
String report2 = '''
{ "SchemaVersion": 2,
  "Results": [
    { "Target": "img-b", "Class": "lang-pkgs", "Type": "npm", "Vulnerabilities": [
        { "VulnerabilityID": "CVE-4", "PkgName": "pkgd", "InstalledVersion": "4.0", "Severity": "MEDIUM" } ] },
    { "Target": "img-a", "Class": "os-pkgs", "Type": "apk", "Vulnerabilities": [
        { "VulnerabilityID": "CVE-3", "PkgName": "pkgc", "InstalledVersion": "3.0", "Severity": "HIGH" },
        { "VulnerabilityID": "CVE-5", "PkgName": "pkge", "InstalledVersion": "5.0", "Severity": "" } ] } ] }
'''

println '== Severity =='
check('parse is case-insensitive / lenient') {
    assertEq Severity.parse('critical'), Severity.CRITICAL
    assertEq Severity.parse(' Medium '), Severity.MEDIUM
    assertEq Severity.parse(null), Severity.UNKNOWN
    assertEq Severity.parse('bogus'), Severity.UNKNOWN
}
check('ordering ranks') {
    assert Severity.CRITICAL.atLeast(Severity.HIGH)
    assert !Severity.LOW.atLeast(Severity.HIGH)
}

println '== Merge =='
def merger = new TrivyReportMerger()
def merged = merger.mergeStrings(['r1.json': report1, 'r2.json': report2])

check('targets deduplicated by name+type, order preserved') {
    assertEq merged.targets*.name, ['img-a', 'img-b']
}
check('duplicate finding counted once across reports') {
    assertEq merged.allVulnerabilities.count { it.cveID == 'CVE-3' }, 1
}
check('total counts') {
    assertEq merged.totalVulnerabilityCount, 5
    assertEq merged.countBySeverity(), [(Severity.UNKNOWN): 1, (Severity.LOW): 1,
                                        (Severity.MEDIUM): 1, (Severity.HIGH): 1, (Severity.CRITICAL): 1]
}
check('source reports recorded') {
    assertEq merged.sourceReports as Set, ['r1.json', 'r2.json'] as Set
}

println '== Filtration by severity =='
check('filter(HIGH) keeps HIGH+CRITICAL only, original untouched') {
    def high = merged.filter(Severity.HIGH)
    assertEq high.allVulnerabilities*.cveID.toSorted(), ['CVE-1', 'CVE-3']
    assertEq merged.totalVulnerabilityCount, 5
}
check('filter(CRITICAL) exact top level') {
    assertEq merged.filter(Severity.CRITICAL).allVulnerabilities*.cveID, ['CVE-1']
}
check('range filter MEDIUM..HIGH') {
    assertEq merged.filter(Severity.MEDIUM, Severity.HIGH).allVulnerabilities*.cveID.toSorted(), ['CVE-3', 'CVE-4']
}
check('empty targets dropped after filtering') {
    def crit = merged.filter(Severity.CRITICAL)
    assertEq crit.targets*.name, ['img-a']
}
check('filterSeverities exact set') {
    assertEq merged.filterSeverities([Severity.LOW, Severity.MEDIUM]).allVulnerabilities*.cveID.toSorted(),
            ['CVE-2', 'CVE-4']
}

println '== Sorting =='
check('natural order: severity DESC then CVSS DESC then CVE ASC') {
    // sorted() orders each target's findings; sortedVulnerabilities is the global flat view
    assertEq merged.sorted().sortedVulnerabilities*.cveID,
            ['CVE-1', 'CVE-3', 'CVE-4', 'CVE-2', 'CVE-5'] // CRIT, HIGH, MED, LOW, UNKNOWN
    assertEq merged.targets.find { it.name == 'img-a' }.vulnerabilities*.cveID,
            ['CVE-1', 'CVE-3', 'CVE-2', 'CVE-5']
}

println '== Serialization =='
check('JSON export parses back and contains findings') {
    def json = new groovy.json.JsonSlurper().parseText(merged.toJson())
    assertEq json.SchemaVersion as int, 2
    assertEq json.Results.collectMany { it.Vulnerabilities }.size(), 5
}
check('Java serialization round-trip preserves model + filters') {
    byte[] bytes = merged.toBytes()
    def restored = MergedTrivyReport.fromBytes(bytes)
    assertEq restored.totalVulnerabilityCount, 5
    assertEq restored.filter(Severity.HIGH).allVulnerabilities*.cveID.toSorted(), ['CVE-1', 'CVE-3']
    assert restored instanceof Serializable
}
check('file round-trips (writeJson / writeBinary / readBinary)') {
    File dir = File.createTempDir()
    File jf = new File(dir, 'merged.json'), bf = new File(dir, 'merged.bin')
    merged.writeJson(jf); merged.writeBinary(bf)
    def back = MergedTrivyReport.readBinary(bf)
    assertEq back.targets*.name, ['img-a', 'img-b']
    assert jf.text.contains('CVE-1')
}

println '== File-based merge (examples) =='
check('mergeFiles on example reports') {
    def m = merger.mergeFiles(['examples/report-alpine.json', 'examples/report-app.json'])
    // busybox CVE-2023-4236 appears in both -> deduped; alpine target merged from both files
    assertEq m.allVulnerabilities.count { it.cveID == 'CVE-2023-4236' }, 1
    assertEq m.targets.find { it.name.startsWith('alpine') }.vulnerabilities.size(), 3
    assertEq m.filter(Severity.HIGH).allVulnerabilities*.severity.toSet(),
            [Severity.HIGH, Severity.CRITICAL] as Set
}
check('missing file raises clear error') {
    try {
        merger.mergeFiles(['nope.json']); assert false: 'should have thrown'
    } catch (IllegalArgumentException e) {
        assert e.message.contains('nope.json')
    }
}

println "\nRESULT: ${passed} passed, ${failed} failed"
System.exit(failed == 0 ? 0 : 1)
