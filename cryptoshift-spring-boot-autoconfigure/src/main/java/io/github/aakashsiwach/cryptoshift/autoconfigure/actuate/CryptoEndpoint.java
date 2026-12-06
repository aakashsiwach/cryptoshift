package io.github.aakashsiwach.cryptoshift.autoconfigure.actuate;

import io.github.aakashsiwach.cryptoshift.autoconfigure.CryptoShiftProperties;
import io.github.aakashsiwach.cryptoshift.autoconfigure.guard.StartupCryptoGuard;
import io.github.aakashsiwach.cryptoshift.core.CryptoShiftVersion;
import io.github.aakashsiwach.cryptoshift.core.advisory.AdvisoryRegistry;
import io.github.aakashsiwach.cryptoshift.core.cbom.CbomGenerator;
import io.github.aakashsiwach.cryptoshift.core.encryption.KemKeyRing;
import io.github.aakashsiwach.cryptoshift.core.inventory.CryptoInventory;
import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaKeyRing;
import io.github.aakashsiwach.cryptoshift.core.policy.Finding;
import io.github.aakashsiwach.cryptoshift.core.policy.Severity;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;

import java.time.Clock;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * {@code /actuator/crypto}: policy, findings, inventory and signing keys.
 * {@code /actuator/crypto/cbom}: CycloneDX 1.6 CBOM of the inventory.
 * Also {@code /actuator/crypto/findings} and {@code /actuator/crypto/inventory}.
 */
@Endpoint(id = "crypto")
public class CryptoEndpoint {

    private final CryptoShiftProperties properties;
    private final AdvisoryRegistry registry;
    private final CryptoInventory inventory;
    private final StartupCryptoGuard guard;
    private final ObjectProvider<MlDsaKeyRing> keyRing;
    private final ObjectProvider<KemKeyRing> encryptionKeyRing;

    public CryptoEndpoint(CryptoShiftProperties properties, AdvisoryRegistry registry, CryptoInventory inventory,
                          StartupCryptoGuard guard, ObjectProvider<MlDsaKeyRing> keyRing,
                          ObjectProvider<KemKeyRing> encryptionKeyRing) {
        this.properties = properties;
        this.registry = registry;
        this.inventory = inventory;
        this.guard = guard;
        this.keyRing = keyRing;
        this.encryptionKeyRing = encryptionKeyRing;
    }

    @ReadOperation
    public Map<String, Object> report() {
        List<Finding> findings = guard.findings();
        Map<Severity, Long> summary = findings.stream()
                .collect(Collectors.groupingBy(Finding::severity, () -> new EnumMap<>(Severity.class), Collectors.counting()));

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("version", CryptoShiftVersion.get());
        report.put("policy", properties.getPolicy());
        report.put("advisories", Map.of("version", registry.version(), "updated", registry.updated()));
        report.put("summary", summary);
        report.put("findings", findings);
        report.put("inventory", inventory.snapshot());
        MlDsaKeyRing ring = keyRing.getIfAvailable();
        if (ring != null) {
            report.put("signingKeys", ring.verificationKeys().stream()
                    .map(k -> Map.of("kid", k.kid(), "alg", k.algorithm().joseName(), "createdAt", k.createdAt().toString()))
                    .toList());
        }
        KemKeyRing encryptionKeys = encryptionKeyRing.getIfAvailable();
        if (encryptionKeys != null) {
            report.put("encryptionKeys", encryptionKeys.keys().stream()
                    .map(k -> Map.of("kid", k.kid(), "suite", k.suite().displayName(), "createdAt", k.createdAt().toString()))
                    .toList());
        }
        return report;
    }

    @ReadOperation
    public Object section(@Selector String section) {
        return switch (section) {
            case "cbom" -> CbomGenerator.generate(inventory.snapshot(), registry, CryptoShiftVersion.get(), Clock.systemUTC());
            case "findings" -> guard.findings();
            case "inventory" -> inventory.snapshot();
            default -> null;
        };
    }
}
