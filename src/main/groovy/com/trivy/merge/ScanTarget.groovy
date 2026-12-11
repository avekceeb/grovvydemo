package com.trivy.merge

import groovy.transform.CompileStatic
import groovy.transform.EqualsAndHashCode

/**
 * One "Result" block of a Trivy report: a scanned target
 * (image, filesystem root, repository...) and its vulnerabilities.
 */
@CompileStatic
@EqualsAndHashCode(includes = ['name', 'type'])
class ScanTarget implements Serializable {

    private static final long serialVersionUID = 1L

    String name        // e.g. "alpine:3.19" or "/app"
    String type        // e.g. "container_image", "apk", "deb", "npm"
    Map metadata = [:] // merged Metadata blocks from all contributing reports
    List<Vulnerability> vulnerabilities = []

    /** Convenience: findings grouped by severity enum. */
    Map<Severity, List<Vulnerability>> groupBySeverity() {
        vulnerabilities.groupBy { it.severity }
    }
}
