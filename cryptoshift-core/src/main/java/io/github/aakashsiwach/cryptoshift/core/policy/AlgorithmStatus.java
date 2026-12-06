package io.github.aakashsiwach.cryptoshift.core.policy;

/**
 * Current standing of an algorithm according to the advisory database.
 */
public enum AlgorithmStatus {
    /** Preferred choice today. */
    RECOMMENDED,
    /** Safe to use, but not the strongest option. */
    ACCEPTABLE,
    /** Still works, but is being phased out. */
    DEPRECATED,
    /** Classical public-key algorithm that a cryptographically relevant quantum computer could break. */
    QUANTUM_VULNERABLE,
    /** Practically broken today. Replace immediately. */
    BROKEN,
    /** Not in the advisory database. */
    UNKNOWN
}
