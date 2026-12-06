package io.github.aakashsiwach.cryptoshift.core.jws;

import org.bouncycastle.jcajce.spec.MLDSAParameterSpec;

import java.util.Optional;

/**
 * ML-DSA parameter sets (NIST FIPS 204) with their JOSE names from RFC 9964.
 */
public enum MlDsaAlgorithm {

    ML_DSA_44("ML-DSA-44", 2),
    ML_DSA_65("ML-DSA-65", 3),
    ML_DSA_87("ML-DSA-87", 5);

    private final String joseName;
    private final int nistSecurityCategory;

    MlDsaAlgorithm(String joseName, int nistSecurityCategory) {
        this.joseName = joseName;
        this.nistSecurityCategory = nistSecurityCategory;
    }

    /** The {@code alg} value used in JWS headers and JWKs. */
    public String joseName() {
        return joseName;
    }

    public int nistSecurityCategory() {
        return nistSecurityCategory;
    }

    MLDSAParameterSpec parameterSpec() {
        return switch (this) {
            case ML_DSA_44 -> MLDSAParameterSpec.ml_dsa_44;
            case ML_DSA_65 -> MLDSAParameterSpec.ml_dsa_65;
            case ML_DSA_87 -> MLDSAParameterSpec.ml_dsa_87;
        };
    }

    public static Optional<MlDsaAlgorithm> fromJoseName(String name) {
        if (name == null) {
            return Optional.empty();
        }
        for (MlDsaAlgorithm algorithm : values()) {
            if (algorithm.joseName.equals(name)) {
                return Optional.of(algorithm);
            }
        }
        return Optional.empty();
    }
}
