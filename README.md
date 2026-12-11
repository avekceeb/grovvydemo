# trivy-merge — Groovy library for merging Trivy JSON reports

Takes any number of [Trivy](https://github.com/aquasecurity/trivy) scan reports in
JSON format (`trivy image --format json -o report.json ...`) and merges them into a
single **serializable** object graph, with filtration by CVE severity.

## Layout

```
src/main/groovy/com/trivy/merge/
  Severity.groovy           UNKNOWN < LOW < MEDIUM < HIGH < CRITICAL (lenient parser)
  Vulnerability.groovy      one finding; Serializable, Comparable (severity/CVSS/CVE order)
  ScanTarget.groovy         one Result block (Target + Type + findings)
  MergedTrivyReport.groovy  the merged model: filter / sort / JSON & binary serialization
  TrivyReportMerger.groovy  entry point: parses & merges files / strings / streams
src/test/groovy/.../TrivyMergeTest.groovy   self-contained test suite
examples/                   sample reports + CLI front-end (trivy-merge.groovy)
```

No external dependencies — only `groovy-all` (JsonSlurper/JsonOutput), tested with Groovy 4.0.21.

## Library usage

```groovy
import com.trivy.merge.*

def merger = new TrivyReportMerger()
MergedTrivyReport merged = merger.mergeFiles(['report1.json', 'report2.json'])
// also available: mergeStrings([...:json]) and mergeStreams(streams, names)

// --- filtration by CVE severity ---
def highPlus  = merged.filter(Severity.HIGH)                  // HIGH and CRITICAL
def range     = merged.filter(Severity.MEDIUM, Severity.HIGH) // MEDIUM..HIGH inclusive
def exactSet  = merged.filterSeverities([Severity.LOW, Severity.CRITICAL])

println merged.countBySeverity()          // e.g. [UNKNOWN:1, LOW:1, ..., CRITICAL:1]

// --- serialization ---
merged.sorted().writeJson(new File('merged.json'))  // trivy-like JSON export
merged.writeBinary(new File('merged.bin'))          // java.io.Serializable snapshot
def restored = MergedTrivyReport.readBinary(new File('merged.bin'))
byte[] bytes = merged.toBytes()                     // or in-memory round-trip
```

### Merge semantics
* Targets are deduplicated by `(Target, Class/Type)`; findings are concatenated, original order preserved.
* Duplicate findings (same CVE + package + installed/fixed version) are kept once — the copy with richer information wins.
* Unknown/missing severities map to `Severity.UNKNOWN`.
* Filtering never mutates the source report; it returns a new `MergedTrivyReport` and drops empty targets.

## CLI example

```bash
groovy -cp src/main/groovy examples/trivy-merge.groovy \
    examples/report-alpine.json examples/report-app.json \
    --min-severity HIGH -o merged.json --bin merged.bin
```

## Tests

```bash
groovy -cp src/main/groovy src/test/groovy/com/trivy/merge/TrivyMergeTest.groovy
```
