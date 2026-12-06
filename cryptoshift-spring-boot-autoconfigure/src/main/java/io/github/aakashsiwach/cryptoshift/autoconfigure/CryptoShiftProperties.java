package io.github.aakashsiwach.cryptoshift.autoconfigure;

import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaAlgorithm;
import io.github.aakashsiwach.cryptoshift.core.policy.CryptoPolicy;
import io.github.aakashsiwach.cryptoshift.core.policy.Severity;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

/**
 * Configuration under the {@code cryptoshift} prefix.
 */
@ConfigurationProperties(prefix = "cryptoshift")
public class CryptoShiftProperties {

    /** How strict to be: classical, hybrid, pq-only or cnsa2. */
    private CryptoPolicy policy = CryptoPolicy.HYBRID;

    private final StartupCheck startupCheck = new StartupCheck();
    private final Jwt jwt = new Jwt();
    private final Advisories advisories = new Advisories();
    private final Encryption encryption = new Encryption();

    public Encryption getEncryption() {
        return encryption;
    }

    public CryptoPolicy getPolicy() {
        return policy;
    }

    public void setPolicy(CryptoPolicy policy) {
        this.policy = policy;
    }

    public StartupCheck getStartupCheck() {
        return startupCheck;
    }

    public Jwt getJwt() {
        return jwt;
    }

    public Advisories getAdvisories() {
        return advisories;
    }

    public static class StartupCheck {

        public enum Mode { OFF, WARN, FAIL }

        /** off: skip; warn: log findings; fail: stop startup on findings at or above fail-on. */
        private Mode mode = Mode.WARN;

        /** Lowest severity that stops startup in fail mode. */
        private Severity failOn = Severity.HIGH;

        public Mode getMode() {
            return mode;
        }

        public void setMode(Mode mode) {
            this.mode = mode;
        }

        public Severity getFailOn() {
            return failOn;
        }

        public void setFailOn(Severity failOn) {
            this.failOn = failOn;
        }
    }

    public static class Jwt {

        /** Register the ML-DSA JwtEncoder and JwtDecoder. */
        private boolean enabled = false;

        /** Signing algorithm for new tokens: ML-DSA-44, ML-DSA-65 or ML-DSA-87. */
        private MlDsaAlgorithm algorithm = MlDsaAlgorithm.ML_DSA_65;

        /** Expected "iss" claim. When set, tokens with another issuer are rejected. */
        private String issuer;

        /** Classical JWS algorithms still accepted during migration, e.g. RS256. Verified by the legacy decoder. */
        private List<String> alsoAccept = new ArrayList<>();

        /** Last day (ISO date, e.g. 2027-03-31) legacy algorithms are accepted. Empty means no end date. */
        private String legacyUntil;

        /** How long a signing key is used before a new one is generated. */
        private Duration keyRotation = Duration.ofDays(30);

        /** How long a retired key keeps verifying tokens. Must be at least the longest token lifetime. */
        private Duration keyRetention = Duration.ofDays(1);

        /** Directory where signing keys are stored. Empty means in memory only (development). */
        private String keyStorePath;

        /** Path of the public JWKS endpoint. */
        private String jwksPath = "/.well-known/cryptoshift/jwks.json";

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public MlDsaAlgorithm getAlgorithm() {
            return algorithm;
        }

        public void setAlgorithm(MlDsaAlgorithm algorithm) {
            this.algorithm = algorithm;
        }

        public String getIssuer() {
            return issuer;
        }

        public void setIssuer(String issuer) {
            this.issuer = issuer;
        }

        public List<String> getAlsoAccept() {
            return alsoAccept;
        }

        public void setAlsoAccept(List<String> alsoAccept) {
            this.alsoAccept = alsoAccept;
        }

        public String getLegacyUntil() {
            return legacyUntil;
        }

        public void setLegacyUntil(String legacyUntil) {
            this.legacyUntil = legacyUntil;
        }

        public Duration getKeyRotation() {
            return keyRotation;
        }

        public void setKeyRotation(Duration keyRotation) {
            this.keyRotation = keyRotation;
        }

        public Duration getKeyRetention() {
            return keyRetention;
        }

        public void setKeyRetention(Duration keyRetention) {
            this.keyRetention = keyRetention;
        }

        public String getKeyStorePath() {
            return keyStorePath;
        }

        public void setKeyStorePath(String keyStorePath) {
            this.keyStorePath = keyStorePath;
        }

        public String getJwksPath() {
            return jwksPath;
        }

        public void setJwksPath(String jwksPath) {
            this.jwksPath = jwksPath;
        }
    }

    public static class Encryption {

        /** Register a CryptoAgileEncryptor bean. */
        private boolean enabled = false;

        /** ML-KEM-768 (default) or ML-KEM-1024 (CNSA 2.0). Changing it only affects new data. */
        private String algorithm = "ML-KEM-768";

        /** How long an encryption key is used for new data. Old keys are kept for decryption. */
        private Duration keyRotation = Duration.ofDays(90);

        /** Directory for encryption keys. Required outside tests: in-memory keys are lost on restart. */
        private String keyStorePath;

        public boolean isEnabled() {
            return enabled;
        }

        public void setEnabled(boolean enabled) {
            this.enabled = enabled;
        }

        public String getAlgorithm() {
            return algorithm;
        }

        public void setAlgorithm(String algorithm) {
            this.algorithm = algorithm;
        }

        public Duration getKeyRotation() {
            return keyRotation;
        }

        public void setKeyRotation(Duration keyRotation) {
            this.keyRotation = keyRotation;
        }

        public String getKeyStorePath() {
            return keyStorePath;
        }

        public void setKeyStorePath(String keyStorePath) {
            this.keyStorePath = keyStorePath;
        }
    }

    public static class Advisories {

        /** Resource location of a newer advisory database, e.g. file:/etc/cryptoshift/advisories.json. */
        private String location;

        public String getLocation() {
            return location;
        }

        public void setLocation(String location) {
            this.location = location;
        }
    }
}
