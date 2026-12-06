package io.github.aakashsiwach.cryptoshift.core.policy;

/**
 * How strict the application wants to be about post-quantum readiness.
 */
public enum CryptoPolicy {
    /** Report only. Quantum-vulnerable algorithms are informational. */
    CLASSICAL,
    /** Migration mode: issue post-quantum, still accept classical where configured. */
    HYBRID,
    /** Post-quantum only. Classical public-key algorithms are high severity. */
    PQ_ONLY,
    /** NSA CNSA 2.0 suite: ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512, LMS/XMSS. */
    CNSA2
}
