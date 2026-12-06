package io.github.aakashsiwach.cryptoshift.autoconfigure.guard;

import io.github.aakashsiwach.cryptoshift.autoconfigure.CryptoShiftProperties;
import io.github.aakashsiwach.cryptoshift.autoconfigure.CryptoShiftProperties.StartupCheck.Mode;
import io.github.aakashsiwach.cryptoshift.core.encryption.EncryptionSuite;
import io.github.aakashsiwach.cryptoshift.core.inventory.CryptoInventory;
import io.github.aakashsiwach.cryptoshift.core.policy.AlgorithmCategory;
import io.github.aakashsiwach.cryptoshift.core.policy.AlgorithmStatus;
import io.github.aakashsiwach.cryptoshift.core.policy.Finding;
import io.github.aakashsiwach.cryptoshift.core.policy.PolicyEvaluator;
import io.github.aakashsiwach.cryptoshift.core.policy.Severity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ResourceLoader;
import org.springframework.util.StringUtils;

import java.io.InputStream;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Stream;

/**
 * Checks the application's crypto configuration at startup and logs a ranked report.
 * In fail mode it stops the application when a finding reaches the configured severity.
 *
 * <p>Checks in v0.1: server TLS protocols and key exchange, server key store certificates,
 * Spring Security resource-server JWT algorithms and cryptoshift's own JWT settings.
 */
public class StartupCryptoGuard implements InitializingBean {

    private static final Logger log = LoggerFactory.getLogger(StartupCryptoGuard.class);
    private static final String SPRING_JWT = "spring.security.oauth2.resourceserver.jwt.";

    private final Environment environment;
    private final ResourceLoader resourceLoader;
    private final PolicyEvaluator evaluator;
    private final CryptoInventory inventory;
    private final CryptoShiftProperties properties;
    private volatile List<Finding> findings = List.of();

    public StartupCryptoGuard(Environment environment, ResourceLoader resourceLoader, PolicyEvaluator evaluator,
                              CryptoInventory inventory, CryptoShiftProperties properties) {
        this.environment = environment;
        this.resourceLoader = resourceLoader;
        this.evaluator = evaluator;
        this.inventory = inventory;
        this.properties = properties;
    }

    /** Findings from the last check, most severe first. */
    public List<Finding> findings() {
        return findings;
    }

    @Override
    public void afterPropertiesSet() {
        Mode mode = properties.getStartupCheck().getMode();
        if (mode == Mode.OFF) {
            return;
        }
        List<Finding> out = new ArrayList<>();
        checkServerTls(out);
        checkSpringSecurityJwt(out);
        checkCryptoShiftJwt(out);
        checkEncryption(out);
        out.sort(Comparator.comparing(Finding::severity).reversed());
        this.findings = List.copyOf(out);
        report(out);

        Severity failOn = properties.getStartupCheck().getFailOn();
        List<Finding> blocking = out.stream().filter(f -> f.severity().isAtLeast(failOn)).toList();
        if (mode == Mode.FAIL && !blocking.isEmpty()) {
            Finding first = blocking.get(0);
            throw new IllegalStateException("cryptoshift: " + blocking.size() + " finding(s) at or above " + failOn
                    + " under policy " + evaluator.policy() + ". First: " + first.asset() + " at " + first.location()
                    + " - " + first.message() + " Set cryptoshift.startup-check.mode=warn to start anyway.");
        }
    }

    // ---- checks -------------------------------------------------------------------------

    private void checkServerTls(List<Finding> out) {
        boolean hasKeyStore = environment.containsProperty("server.ssl.key-store");
        boolean hasBundle = environment.containsProperty("server.ssl.bundle");
        if ((!hasKeyStore && !hasBundle)
                || !environment.getProperty("server.ssl.enabled", Boolean.class, Boolean.TRUE)) {
            return;
        }

        String[] protocols = environment.getProperty("server.ssl.enabled-protocols", String[].class);
        if (protocols == null || protocols.length == 0) {
            evaluate(out, "TLSv1.3", "server.ssl.enabled-protocols (JVM default)");
            evaluate(out, "TLSv1.2", "server.ssl.enabled-protocols (JVM default)");
        } else {
            for (String protocol : protocols) {
                evaluate(out, protocol.trim(), "server.ssl.enabled-protocols");
            }
        }

        String groups = System.getProperty("jdk.tls.namedGroups");
        if (groups != null && groups.toUpperCase(Locale.ROOT).contains("MLKEM")) {
            evaluate(out, "X25519MLKEM768", "jdk.tls.namedGroups");
        } else {
            evaluate(out, "X25519", "TLS key exchange (JVM default named groups)");
        }

        if (hasBundle) {
            out.add(new Finding("ssl-bundle:" + environment.getProperty("server.ssl.bundle"), "server.ssl.bundle",
                    AlgorithmCategory.UNKNOWN, AlgorithmStatus.UNKNOWN, Severity.INFO,
                    "SSL bundles are not inspected yet (planned).", null));
        }
        if (hasKeyStore) {
            inspectKeyStore(out);
        }
    }

    private void inspectKeyStore(List<Finding> out) {
        String location = environment.getProperty("server.ssl.key-store");
        String type = environment.getProperty("server.ssl.key-store-type",
                location.toLowerCase(Locale.ROOT).endsWith(".jks") ? "JKS" : "PKCS12");
        String password = environment.getProperty("server.ssl.key-store-password");
        try (InputStream in = resourceLoader.getResource(location).getInputStream()) {
            KeyStore keyStore = KeyStore.getInstance(type);
            keyStore.load(in, password != null ? password.toCharArray() : null);
            for (String alias : Collections.list(keyStore.aliases())) {
                if (!(keyStore.getCertificate(alias) instanceof X509Certificate certificate)) {
                    continue;
                }
                String where = "server.ssl.key-store[" + alias + "]";
                PublicKey key = certificate.getPublicKey();
                String detail = "Certificate valid until " + certificate.getNotAfter().toInstant() + ".";
                if (key instanceof RSAPublicKey rsa) {
                    detail = "RSA-" + rsa.getModulus().bitLength() + ". " + detail;
                }
                Finding finding = evaluator.evaluate(key.getAlgorithm(), where).withDetail(detail);
                out.add(finding);
                inventory.record(key.getAlgorithm(), finding.category(), where);

                String signatureAlgorithm = certificate.getSigAlgName();
                int with = signatureAlgorithm.toUpperCase(Locale.ROOT).indexOf("WITH");
                if (with > 0) {
                    evaluate(out, signatureAlgorithm.substring(0, with), where + " signature hash");
                }
            }
        } catch (Exception e) {
            out.add(new Finding(location, "server.ssl.key-store", AlgorithmCategory.UNKNOWN, AlgorithmStatus.UNKNOWN,
                    Severity.LOW, "Could not inspect key store: " + e.getMessage(), null));
        }
    }

    private void checkSpringSecurityJwt(List<Finding> out) {
        boolean configured = Stream.of("jwk-set-uri", "issuer-uri", "public-key-location")
                .anyMatch(key -> environment.containsProperty(SPRING_JWT + key));
        if (!configured) {
            return;
        }
        String[] algorithms = environment.getProperty(SPRING_JWT + "jws-algorithms", String[].class,
                new String[] {"RS256"});
        for (String algorithm : algorithms) {
            evaluate(out, algorithm.trim(), SPRING_JWT + "jws-algorithms");
        }
    }

    private void checkCryptoShiftJwt(List<Finding> out) {
        CryptoShiftProperties.Jwt jwt = properties.getJwt();
        if (!jwt.isEnabled()) {
            return;
        }
        evaluate(out, jwt.getAlgorithm().joseName(), "cryptoshift.jwt.algorithm");
        for (String legacy : jwt.getAlsoAccept()) {
            evaluate(out, legacy, "cryptoshift.jwt.also-accept");
        }
        if (!jwt.getAlsoAccept().isEmpty() && !StringUtils.hasText(jwt.getLegacyUntil())) {
            out.add(new Finding("legacy-jwt", "cryptoshift.jwt.legacy-until", AlgorithmCategory.SIGNATURE,
                    AlgorithmStatus.UNKNOWN, Severity.LOW,
                    "Legacy JWT algorithms are accepted with no end date.",
                    "Set cryptoshift.jwt.legacy-until to finish the migration."));
        }
        if (!StringUtils.hasText(jwt.getKeyStorePath())) {
            out.add(new Finding("ml-dsa-keys", "cryptoshift.jwt.key-store-path", AlgorithmCategory.SIGNATURE,
                    AlgorithmStatus.UNKNOWN, Severity.MEDIUM,
                    "Signing keys are in memory only: tokens stop verifying after a restart.",
                    "Configure durable key management before deploying beyond local development."));
        } else {
            out.add(new Finding("ml-dsa-plaintext-files", "cryptoshift.jwt.key-store-path", AlgorithmCategory.SIGNATURE,
                    AlgorithmStatus.UNKNOWN, Severity.HIGH,
                    "The built-in file store persists unencrypted PKCS#8 private keys; filesystem permissions are not encryption. File stores are single-instance only and do not coordinate replicas.",
                    "Do not use the built-in file store for production or multiple replicas. Use a KMS/HSM-backed key provider when available."));
        }
    }

    private void checkEncryption(List<Finding> out) {
        CryptoShiftProperties.Encryption encryption = properties.getEncryption();
        if (!encryption.isEnabled()) {
            return;
        }
        Optional<EncryptionSuite> suite = EncryptionSuite.fromName(encryption.getAlgorithm());
        if (suite.isEmpty()) {
            out.add(new Finding(encryption.getAlgorithm(), "cryptoshift.encryption.algorithm", AlgorithmCategory.UNKNOWN,
                    AlgorithmStatus.UNKNOWN, Severity.HIGH, "Unsupported data-encryption algorithm.",
                    "Use ML-KEM-768 or ML-KEM-1024."));
            return;
        }
        evaluate(out, suite.get().kemName(), "cryptoshift.encryption.algorithm");
        evaluate(out, "AES-256-GCM", "cryptoshift.encryption.algorithm");
        if (!StringUtils.hasText(encryption.getKeyStorePath())) {
            out.add(new Finding("ml-kem-keys", "cryptoshift.encryption.key-store-path", AlgorithmCategory.KEY_EXCHANGE,
                    AlgorithmStatus.UNKNOWN, Severity.HIGH,
                    "Encryption keys are in memory only: anything encrypted now cannot be decrypted after a restart.",
                    "Configure durable key management before encrypting data."));
        } else {
            out.add(new Finding("ml-kem-plaintext-files", "cryptoshift.encryption.key-store-path", AlgorithmCategory.KEY_EXCHANGE,
                    AlgorithmStatus.UNKNOWN, Severity.HIGH,
                    "The built-in file store persists unencrypted PKCS#8 private keys and does not coordinate multiple replicas.",
                    "Do not use the built-in file store for production or multiple replicas. Use a KMS/HSM-backed key provider when available."));
        }
    }

    private void evaluate(List<Finding> out, String asset, String location) {
        Finding finding = evaluator.evaluate(asset, location);
        out.add(finding);
        inventory.record(asset, finding.category(), location);
    }

    private void report(List<Finding> out) {
        long actionable = out.stream().filter(f -> f.severity().isAtLeast(Severity.LOW)).count();
        log.info("cryptoshift: policy={}, advisories={}, {} finding(s), {} need action",
                evaluator.policy(), evaluator.registry().version(), out.size(), actionable);
        for (Finding f : out) {
            String line = String.format("cryptoshift: [%s] %s at %s - %s%s", f.severity(), f.asset(), f.location(),
                    f.message(), f.recommendation() != null ? " -> " + f.recommendation() : "");
            if (f.severity().isAtLeast(Severity.MEDIUM)) {
                log.warn(line);
            } else {
                log.info(line);
            }
        }
    }
}
