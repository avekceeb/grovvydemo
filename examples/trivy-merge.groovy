#!/usr/bin/env groovy
/*
 * trivy-merge.groovy - command line front-end for the trivy-merge library.
 *
 * Usage:
 *   groovy -cp src/main/groovy examples/trivy-merge.groovy report1.json report2.json [...] \
 *       [--min-severity LOW|MEDIUM|HIGH|CRITICAL] [--max-severity SEV] \
 *       [-o merged.json] [--bin merged.bin]
 */
import com.trivy.merge.Severity
import com.trivy.merge.TrivyReportMerger

def usage = {
    System.err << '''Usage: groovy trivy-merge.groovy <report.json>... [options]
  --min-severity <sev>  keep findings with severity >= sev (LOW|MEDIUM|HIGH|CRITICAL)
  --max-severity <sev>  keep findings with severity <= sev
  -o, --out <file>      write merged JSON report
  --bin <file>          write Java-serialized (.bin) snapshot of the merged object
  -h, --help            show this help
'''
    System.exit(2)
}

List<String> inputs = []
String minSev = null, maxSev = null, out = null, bin = null
List<String> argsl = args as List
for (int i = 0; i < argsl.size(); i++) {
    String a = argsl[i]
    switch (a) {
        case '--min-severity': minSev = argsl[++]; break
        case '--max-severity': maxSev = argsl[++]; break
        case ['-o', '--out'] as List: out = argsl[++]; break
        case '--bin': bin = argsl[++]; break
        case ['-h', '--help'] as List: usage()
        default: inputs << a
    }
}
if (!inputs) usage()

def merged = new TrivyReportMerger().mergeFiles(inputs)
println "Merged ${merged.sourceReports.size()} report(s): ${merged}"

if (minSev || maxSev) {
    merged = merged.filter(minSev ? Severity.parse(minSev) : Severity.UNKNOWN,
            maxSev ? Severity.parse(maxSev) : null)
    println "After filtration: ${merged}"
}
merged.sorted()

if (out) {
    merged.writeJson(new File(out))
    println "Wrote JSON -> ${out}"
} else {
    println merged.toJson()
}
if (bin) {
    merged.writeBinary(new File(bin))
    println "Wrote serialized object -> ${bin}"
}
