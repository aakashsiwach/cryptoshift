package io.github.aakashsiwach.cryptoshift.core.encryption;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.jcajce.spec.MLKEMParameterSpec;

import java.util.Optional;

/**
 * A complete encryption recipe: key encapsulation (ML-KEM, FIPS 203), key derivation (HKDF)
 * and authenticated encryption (AES-256-GCM). The suite ID is stored in every envelope, so
 * new suites can be added later and old data still decrypts.
 */
public enum EncryptionSuite {

    /** ML-KEM-768 + HKDF-SHA256 + AES-256-GCM. NIST security category 3. Default. */
    MLKEM768_HKDF_SHA256_A256GCM(1, "ML-KEM-768", 1088),

    /** ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM. Matches the NSA CNSA 2.0 algorithm suite. */
    MLKEM1024_HKDF_SHA384_A256GCM(2, "ML-KEM-1024", 1568);

    private final int id;
    private final String kemName;
    private final int encapsulationLength;

    EncryptionSuite(int id, String kemName, int encapsulationLength) {
        this.id = id;
        this.kemName = kemName;
        this.encapsulationLength = encapsulationLength;
    }

    /** One-byte identifier written into envelopes. Never reuse an ID. */
    public int id() {
        return id;
    }

    /** e.g. {@code ML-KEM-768}. */
    public String kemName() {
        return kemName;
    }

    /** Size of the ML-KEM ciphertext (encapsulation) in bytes, per FIPS 203. */
    public int encapsulationLength() {
        return encapsulationLength;
    }

    /** Human-readable name, e.g. {@code ML-KEM-768+HKDF-SHA256+AES-256-GCM}. */
    public String displayName() {
        return kemName + "+HKDF-" + (this == MLKEM768_HKDF_SHA256_A256GCM ? "SHA256" : "SHA384") + "+AES-256-GCM";
    }

    MLKEMParameterSpec parameterSpec() {
        return switch (this) {
            case MLKEM768_HKDF_SHA256_A256GCM -> MLKEMParameterSpec.ml_kem_768;
            case MLKEM1024_HKDF_SHA384_A256GCM -> MLKEMParameterSpec.ml_kem_1024;
        };
    }

    Digest newKdfDigest() {
        return switch (this) {
            case MLKEM768_HKDF_SHA256_A256GCM -> new SHA256Digest();
            case MLKEM1024_HKDF_SHA384_A256GCM -> new SHA384Digest();
        };
    }

    public static Optional<EncryptionSuite> fromId(int id) {
        for (EncryptionSuite suite : values()) {
            if (suite.id == id) {
                return Optional.of(suite);
            }
        }
        return Optional.empty();
    }

    /** Accepts {@code ML-KEM-768} / {@code ML-KEM-1024} (case-insensitive) or the enum name. */
    public static Optional<EncryptionSuite> fromName(String name) {
        if (name == null) {
            return Optional.empty();
        }
        String normalized = name.trim();
        for (EncryptionSuite suite : values()) {
            if (suite.kemName.equalsIgnoreCase(normalized) || suite.name().equalsIgnoreCase(normalized)
                    || suite.displayName().equalsIgnoreCase(normalized)) {
                return Optional.of(suite);
            }
        }
        return Optional.empty();
    }
}
