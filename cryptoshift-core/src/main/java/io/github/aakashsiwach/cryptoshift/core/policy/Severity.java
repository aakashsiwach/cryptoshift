package io.github.aakashsiwach.cryptoshift.core.policy;

/**
 * Severity of a finding, lowest to highest.
 */
public enum Severity {
    OK,
    INFO,
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL;

    public boolean isAtLeast(Severity other) {
        return compareTo(other) >= 0;
    }
}
