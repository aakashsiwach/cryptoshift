package io.github.aakashsiwach.cryptoshift.core.cbom;

import io.github.aakashsiwach.cryptoshift.core.advisory.AdvisoryRegistry;
import io.github.aakashsiwach.cryptoshift.core.advisory.AlgorithmAdvisory;
import io.github.aakashsiwach.cryptoshift.core.inventory.CryptoInventory.InventoryItem;
import io.github.aakashsiwach.cryptoshift.core.policy.AlgorithmCategory;
import io.github.aakashsiwach.cryptoshift.core.policy.AlgorithmStatus;

import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

/**
 * Builds a CycloneDX 1.6 Cryptography Bill of Materials (CBOM) from an inventory, so
 * output can be combined with other CBOM tools such as CBOMkit.
 */
public final class CbomGenerator {

    private CbomGenerator() {
    }

    public static Map<String, Object> generate(List<InventoryItem> items, AdvisoryRegistry registry,
                                               String toolVersion, Clock clock) {
        Map<String, Object> bom = new LinkedHashMap<>();
        bom.put("bomFormat", "CycloneDX");
        bom.put("specVersion", "1.6");
        bom.put("serialNumber", "urn:uuid:" + UUID.randomUUID());
        bom.put("version", 1);

        Map<String, Object> tool = new LinkedHashMap<>();
        tool.put("type", "application");
        tool.put("name", "cryptoshift");
        tool.put("version", toolVersion);
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("timestamp", clock.instant().toString());
        metadata.put("tools", Map.of("components", List.of(tool)));
        bom.put("metadata", metadata);

        List<Map<String, Object>> components = new ArrayList<>();
        for (InventoryItem item : items) {
            components.add(component(item, registry.lookup(item.name())));
        }
        bom.put("components", components);
        return bom;
    }

    private static Map<String, Object> component(InventoryItem item, Optional<AlgorithmAdvisory> advisory) {
        AlgorithmCategory category = advisory.map(AlgorithmAdvisory::category).orElse(item.category());
        AlgorithmStatus status = advisory.map(AlgorithmAdvisory::status).orElse(AlgorithmStatus.UNKNOWN);

        Map<String, Object> crypto = new LinkedHashMap<>();
        if (category == AlgorithmCategory.PROTOCOL) {
            crypto.put("assetType", "protocol");
            Map<String, Object> protocol = new LinkedHashMap<>();
            protocol.put("type", item.name().toUpperCase(Locale.ROOT).startsWith("TLS") ? "tls" : "other");
            protocol.put("version", item.name().replaceAll("(?i)^(TLSv?|SSLv?)", ""));
            crypto.put("protocolProperties", protocol);
        } else {
            crypto.put("assetType", "algorithm");
            Map<String, Object> algorithm = new LinkedHashMap<>();
            algorithm.put("primitive", primitive(item.name(), category));
            algorithm.put("nistQuantumSecurityLevel", advisory.map(AlgorithmAdvisory::nistQuantumLevel).orElse(0));
            crypto.put("algorithmProperties", algorithm);
        }

        Map<String, Object> component = new LinkedHashMap<>();
        component.put("type", "cryptographic-asset");
        component.put("bom-ref", "crypto:" + item.name().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9.]+", "-"));
        component.put("name", item.name());
        component.put("cryptoProperties", crypto);
        component.put("properties", List.of(
                Map.of("name", "cryptoshift:status", "value", status.name()),
                Map.of("name", "cryptoshift:locations", "value", String.join(", ", item.locations())),
                Map.of("name", "cryptoshift:uses", "value", Long.toString(item.uses()))));
        return component;
    }

    private static String primitive(String name, AlgorithmCategory category) {
        String upper = name.toUpperCase(Locale.ROOT);
        return switch (category) {
            case SIGNATURE -> "signature";
            case KEY_EXCHANGE -> upper.contains("MLKEM") || upper.contains("ML-KEM") ? "kem" : "key-agree";
            case SYMMETRIC -> upper.startsWith("HS") || upper.startsWith("HMAC") ? "mac"
                    : upper.contains("GCM") ? "ae" : "block-cipher";
            case HASH -> "hash";
            case PROTOCOL, UNKNOWN -> "unknown";
        };
    }
}
