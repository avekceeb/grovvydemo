package com.trivy.merge

/**
 * CVE severity levels as reported by Trivy, ordered from lowest to highest.
 * Unknown / missing severities are ranked below LOW.
 */
enum Severity {

    UNKNOWN(0),
    LOW(1),
    MEDIUM(2),
    HIGH(3),
    CRITICAL(4)

    final int rank

    Severity(int rank) {
        this.rank = rank
    }

    /**
     * Lenient parser: accepts any capitalisation ("critical", "CRITICAL", ...).
     * Anything unrecognised (including null / empty) maps to UNKNOWN.
     */
    static Severity parse(String value) {
        if (!value?.trim()) return UNKNOWN
        try {
            return valueOf(value.trim().toUpperCase(Locale.ROOT))
        } catch (IllegalArgumentException ignored) {
            return UNKNOWN
        }
    }

    boolean atLeast(Severity other) {
        this.rank >= other.rank
    }
}
