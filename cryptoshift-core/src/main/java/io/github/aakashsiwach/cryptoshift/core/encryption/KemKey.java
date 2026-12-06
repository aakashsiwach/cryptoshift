package io.github.aakashsiwach.cryptoshift.core.encryption;

import io.github.aakashsiwach.cryptoshift.core.jws.Base64Url;
import io.github.aakashsiwach.cryptoshift.core.jws.Providers;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;

/**
 * An ML-KEM key pair used for data encryption, with a short key ID stored in each envelope.
 */
public record KemKey(String kid, EncryptionSuite suite, Instant createdAt, PublicKey publicKey, PrivateKey privateKey) {

    public KemKey {
        Objects.requireNonNull(kid, "kid");
        Objects.requireNonNull(suite, "suite");
        Objects.requireNonNull(createdAt, "createdAt");
        Objects.requireNonNull(publicKey, "publicKey");
        Objects.requireNonNull(privateKey, "privateKey");
    }

    public static KemKey generate(EncryptionSuite suite, Instant createdAt) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("ML-KEM", Providers.bouncyCastle());
            generator.initialize(suite.parameterSpec(), new SecureRandom());
            KeyPair pair = generator.generateKeyPair();
            return new KemKey(keyId(pair.getPublic()), suite, createdAt, pair.getPublic(), pair.getPrivate());
        } catch (GeneralSecurityException e) {
            throw new EncryptionException("ML-KEM key generation failed", e);
        }
    }

    /** First 16 bytes of SHA-256 over the encoded public key, base64url (22 characters). */
    static String keyId(PublicKey publicKey) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(publicKey.getEncoded());
            return Base64Url.encode(Arrays.copyOf(digest, 16));
        } catch (GeneralSecurityException e) {
            throw new EncryptionException("SHA-256 unavailable", e);
        }
    }

    @Override
    public String toString() {
        // Deliberately excludes key material.
        return "KemKey[kid=" + kid + ", suite=" + suite.displayName() + ", createdAt=" + createdAt + "]";
    }
}
