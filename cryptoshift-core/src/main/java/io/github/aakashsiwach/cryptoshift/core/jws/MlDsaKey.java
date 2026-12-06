package io.github.aakashsiwach.cryptoshift.core.jws;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * An ML-DSA key pair with its key ID and creation time.
 *
 * <p>The key ID is the RFC 7638-style thumbprint of the public JWK defined in RFC 9964
 * (SHA-256 over {@code {"alg","kty","pub"}}).
 */
public record MlDsaKey(String kid, MlDsaAlgorithm algorithm, Instant createdAt, PublicKey publicKey, PrivateKey privateKey) {

    public MlDsaKey {
        Objects.requireNonNull(kid, "kid");
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(createdAt, "createdAt");
        Objects.requireNonNull(publicKey, "publicKey");
    }

    public static MlDsaKey generate(MlDsaAlgorithm algorithm, Instant createdAt) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-DSA", Providers.bouncyCastle());
            generator.initialize(algorithm.parameterSpec(), new SecureRandom());
            KeyPair pair = generator.generateKeyPair();
            return new MlDsaKey(thumbprint(algorithm, pair.getPublic()), algorithm, createdAt, pair.getPublic(), pair.getPrivate());
        } catch (GeneralSecurityException e) {
            throw new JwsException("ML-DSA key generation failed", e);
        }
    }

    /** Raw ML-DSA public key bytes (the contents of the SubjectPublicKeyInfo bit string). */
    public byte[] rawPublicKey() {
        return raw(publicKey);
    }

    public boolean canSign() {
        return privateKey != null;
    }

    /** Public JWK in the RFC 9964 "AKP" key type. Never contains private material. */
    public Map<String, Object> toPublicJwk() {
        Map<String, Object> jwk = new LinkedHashMap<>();
        jwk.put("kty", "AKP");
        jwk.put("alg", algorithm.joseName());
        jwk.put("pub", Base64Url.encode(rawPublicKey()));
        jwk.put("kid", kid);
        jwk.put("use", "sig");
        return jwk;
    }

    static byte[] raw(PublicKey key) {
        return SubjectPublicKeyInfo.getInstance(key.getEncoded()).getPublicKeyData().getOctets();
    }

    static String thumbprint(MlDsaAlgorithm algorithm, PublicKey key) {
        // Members in lexicographic order, no whitespace, as RFC 7638 requires.
        String json = "{\"alg\":\"" + algorithm.joseName() + "\",\"kty\":\"AKP\",\"pub\":\""
                + Base64Url.encode(raw(key)) + "\"}";
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(json.getBytes(StandardCharsets.UTF_8));
            return Base64Url.encode(digest);
        } catch (GeneralSecurityException e) {
            throw new JwsException("SHA-256 unavailable", e);
        }
    }

    @Override
    public String toString() {
        // Deliberately excludes key material.
        return "MlDsaKey[kid=" + kid + ", alg=" + algorithm.joseName() + ", createdAt=" + createdAt + "]";
    }
}
