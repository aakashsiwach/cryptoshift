package io.github.aakashsiwach.cryptoshift.core.policy;

import io.github.aakashsiwach.cryptoshift.core.advisory.AdvisoryRegistry;
import io.github.aakashsiwach.cryptoshift.core.advisory.AlgorithmAdvisory;

import java.util.Objects;
import java.util.Optional;

/**
 * Scores an algorithm against the advisory database under a {@link CryptoPolicy}.
 */
public final class PolicyEvaluator {

    private final AdvisoryRegistry registry;
    private final CryptoPolicy policy;

    public PolicyEvaluator(AdvisoryRegistry registry, CryptoPolicy policy) {
        this.registry = Objects.requireNonNull(registry, "registry");
        this.policy = Objects.requireNonNull(policy, "policy");
    }

    public CryptoPolicy policy() {
        return policy;
    }

    public AdvisoryRegistry registry() {
        return registry;
    }

    public Finding evaluate(String asset, String location) {
        Optional<AlgorithmAdvisory> found = registry.lookup(asset);
        if (found.isEmpty()) {
            return new Finding(asset, location, AlgorithmCategory.UNKNOWN, AlgorithmStatus.UNKNOWN, Severity.LOW,
                    "Not in the advisory database (version " + registry.version() + "). Review manually.", null);
        }
        AlgorithmAdvisory advisory = found.get();
        Severity severity = severity(advisory);
        String recommendation = severity.isAtLeast(Severity.LOW) ? recommendation(advisory.category()) : null;
        return new Finding(asset, location, advisory.category(), advisory.status(), severity,
                message(advisory), recommendation);
    }

    Severity severity(AlgorithmAdvisory advisory) {
        boolean strict = policy == CryptoPolicy.PQ_ONLY || policy == CryptoPolicy.CNSA2;
        return switch (advisory.status()) {
            case BROKEN -> Severity.CRITICAL;
            case QUANTUM_VULNERABLE -> switch (policy) {
                case CLASSICAL -> Severity.INFO;
                // Key exchange is exposed to "harvest now, decrypt later", so it ranks above signatures.
                case HYBRID -> advisory.category() == AlgorithmCategory.KEY_EXCHANGE
                        || advisory.category() == AlgorithmCategory.PROTOCOL ? Severity.HIGH : Severity.MEDIUM;
                case PQ_ONLY, CNSA2 -> Severity.HIGH;
            };
            case DEPRECATED -> strict ? Severity.HIGH : Severity.MEDIUM;
            case ACCEPTABLE -> policy == CryptoPolicy.CNSA2 && !advisory.cnsa2() ? Severity.MEDIUM : Severity.OK;
            case RECOMMENDED -> policy == CryptoPolicy.CNSA2 && !advisory.cnsa2() ? Severity.LOW : Severity.OK;
            case UNKNOWN -> Severity.LOW;
        };
    }

    private static String message(AlgorithmAdvisory advisory) {
        String base = switch (advisory.status()) {
            case RECOMMENDED -> "Recommended.";
            case ACCEPTABLE -> "Acceptable.";
            case DEPRECATED -> "Deprecated; being phased out.";
            case QUANTUM_VULNERABLE -> "Quantum-vulnerable classical public-key cryptography.";
            case BROKEN -> "Broken; replace immediately.";
            case UNKNOWN -> "Unknown status.";
        };
        return advisory.note() == null || advisory.note().isBlank() ? base : base + " " + advisory.note();
    }

    private static String recommendation(AlgorithmCategory category) {
        return switch (category) {
            case SIGNATURE -> "Sign with ML-DSA-65 (ML-DSA-87 for CNSA 2.0) and keep the algorithm configurable.";
            case KEY_EXCHANGE -> "Use TLS 1.3 with hybrid X25519MLKEM768, or ML-KEM-1024 for CNSA 2.0.";
            case PROTOCOL -> "Use TLS 1.3 with a hybrid post-quantum key exchange.";
            case SYMMETRIC -> "Use AES-256-GCM.";
            case HASH -> "Use SHA-384 or SHA-512.";
            case UNKNOWN -> "Check this algorithm against current NIST and NSA guidance.";
        };
    }
}
