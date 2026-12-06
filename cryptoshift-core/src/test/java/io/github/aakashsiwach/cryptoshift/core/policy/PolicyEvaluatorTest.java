package io.github.aakashsiwach.cryptoshift.core.policy;

import io.github.aakashsiwach.cryptoshift.core.advisory.AdvisoryRegistry;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PolicyEvaluatorTest {

    private final AdvisoryRegistry registry = AdvisoryRegistry.loadDefault();

    private Finding evaluate(CryptoPolicy policy, String asset) {
        return new PolicyEvaluator(registry, policy).evaluate(asset, "test");
    }

    @Test
    void jwtAliasesResolveToTheirAlgorithm() {
        assertThat(registry.lookup("RS256")).get().extracting(a -> a.name()).isEqualTo("RSA");
        assertThat(registry.lookup("es256")).get().extracting(a -> a.name()).isEqualTo("ECDSA");
        assertThat(registry.lookup("SHA256")).get().extracting(a -> a.name()).isEqualTo("SHA-256");
    }

    @Test
    void classicalSignaturesAreMediumInHybridAndHighWhenStrict() {
        assertThat(evaluate(CryptoPolicy.CLASSICAL, "RS256").severity()).isEqualTo(Severity.INFO);
        assertThat(evaluate(CryptoPolicy.HYBRID, "RS256").severity()).isEqualTo(Severity.MEDIUM);
        assertThat(evaluate(CryptoPolicy.PQ_ONLY, "RS256").severity()).isEqualTo(Severity.HIGH);
    }

    @Test
    void classicalKeyExchangeRanksAboveSignaturesInHybrid() {
        Finding finding = evaluate(CryptoPolicy.HYBRID, "X25519");
        assertThat(finding.severity()).isEqualTo(Severity.HIGH);
        assertThat(finding.recommendation()).contains("ML");
    }

    @Test
    void brokenAlgorithmsAreAlwaysCritical() {
        assertThat(evaluate(CryptoPolicy.CLASSICAL, "SHA-1").severity()).isEqualTo(Severity.CRITICAL);
        assertThat(evaluate(CryptoPolicy.HYBRID, "TLSv1.1").severity()).isEqualTo(Severity.CRITICAL);
    }

    @Test
    void postQuantumAlgorithmsAreOk() {
        Finding finding = evaluate(CryptoPolicy.HYBRID, "ML-DSA-65");
        assertThat(finding.severity()).isEqualTo(Severity.OK);
        assertThat(finding.recommendation()).isNull();
    }

    @Test
    void cnsa2FlagsNonSuiteAlgorithms() {
        assertThat(evaluate(CryptoPolicy.CNSA2, "ML-DSA-87").severity()).isEqualTo(Severity.OK);
        assertThat(evaluate(CryptoPolicy.CNSA2, "ML-DSA-65").severity()).isEqualTo(Severity.LOW);
        assertThat(evaluate(CryptoPolicy.CNSA2, "AES-128").severity()).isEqualTo(Severity.MEDIUM);
    }

    @Test
    void unknownAlgorithmsAreLowAndFlaggedForReview() {
        Finding finding = evaluate(CryptoPolicy.HYBRID, "ROT13");
        assertThat(finding.severity()).isEqualTo(Severity.LOW);
        assertThat(finding.status()).isEqualTo(AlgorithmStatus.UNKNOWN);
    }
}
