package io.github.aakashsiwach.cryptoshift.core.encryption;

import io.github.aakashsiwach.cryptoshift.core.inventory.CryptoInventory;
import io.github.aakashsiwach.cryptoshift.core.jws.Base64Url;
import io.github.aakashsiwach.cryptoshift.core.jws.JwsException;
import io.github.aakashsiwach.cryptoshift.core.jws.Providers;
import io.github.aakashsiwach.cryptoshift.core.policy.AlgorithmCategory;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.jcajce.SecretKeyWithEncapsulation;
import org.bouncycastle.jcajce.spec.KEMExtractSpec;
import org.bouncycastle.jcajce.spec.KEMGenerateSpec;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;

/**
 * Encrypts data so it can be moved to new algorithms and keys later.
 *
 * <p>Each message gets a fresh ML-KEM encapsulation; the shared secret goes through HKDF (with the
 * envelope header as context) to an AES-256-GCM key. The header, which names the suite and key, is
 * authenticated, as is the optional caller-supplied {@code context} (e.g. {@code "users.ssn:42"}),
 * which binds a ciphertext to where it is stored so it cannot be swapped into another row or column.
 *
 * <h2>Envelope format (version 1)</h2>
 * <pre>
 *  "CS" | 0x01 | suite id (1) | kid length (1) | kid (ASCII) | encapsulation length (2, big-endian)
 *       | encapsulation | nonce (12) | AES-GCM ciphertext + 16-byte tag
 * </pre>
 * Everything before the nonce is the header. String methods use unpadded base64url.
 */
public final class CryptoAgileEncryptor {

    public static final int FORMAT_VERSION = 1;

    private static final byte[] MAGIC = {'C', 'S'};
    private static final byte[] KDF_LABEL = "cryptoshift/envelope/v1".getBytes(StandardCharsets.US_ASCII);
    private static final int NONCE_LENGTH = 12;
    private static final int TAG_BITS = 128;
    private static final int MIN_HEADER = MAGIC.length + 1 + 1 + 1;
    /** Defensive bound for API inputs; applications needing larger payloads should use a streaming design. */
    public static final int MAX_PLAINTEXT_BYTES = 1024 * 1024;
    public static final int MAX_ENVELOPE_BYTES = MAX_PLAINTEXT_BYTES + 8192;
    private static final int MAX_BASE64_ENVELOPE_CHARS = ((MAX_ENVELOPE_BYTES + 2) / 3) * 4;

    private final KemKeyRing keyRing;
    private final CryptoInventory inventory;
    private final SecureRandom random = new SecureRandom();

    public CryptoAgileEncryptor(KemKeyRing keyRing) {
        this(keyRing, null);
    }

    /** @param inventory optional; records the algorithms actually used */
    public CryptoAgileEncryptor(KemKeyRing keyRing, CryptoInventory inventory) {
        this.keyRing = Objects.requireNonNull(keyRing, "keyRing");
        this.inventory = inventory;
    }

    // ---- bytes ------------------------------------------------------------------------

    public byte[] encrypt(byte[] plaintext, byte[] context) {
        Objects.requireNonNull(plaintext, "plaintext");
        if (plaintext.length > MAX_PLAINTEXT_BYTES) {
            throw new EncryptionException("Plaintext exceeds maximum supported size of " + MAX_PLAINTEXT_BYTES + " bytes");
        }
        KemKey key = keyRing.current();
        EncryptionSuite suite = key.suite();
        try {
            KeyGenerator kem = KeyGenerator.getInstance("ML-KEM", Providers.bouncyCastle());
            kem.init(new KEMGenerateSpec(key.publicKey(), "AES", 256), random);
            SecretKeyWithEncapsulation shared = (SecretKeyWithEncapsulation) kem.generateKey();

            byte[] header = header(suite, key.kid(), shared.getEncapsulation());
            byte[] aesKey = deriveKey(suite, shared.getEncoded(), header);
            try {
                byte[] nonce = new byte[NONCE_LENGTH];
                random.nextBytes(nonce);

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(TAG_BITS, nonce));
                cipher.updateAAD(header);
                cipher.updateAAD(context == null ? new byte[0] : context);
                byte[] ciphertext = cipher.doFinal(plaintext);

                record(suite);
                return ByteBuffer.allocate(header.length + nonce.length + ciphertext.length)
                        .put(header).put(nonce).put(ciphertext).array();
            } finally {
                Arrays.fill(aesKey, (byte) 0);
            }
        } catch (GeneralSecurityException e) {
            throw new EncryptionException("Encryption failed", e);
        }
    }

    public byte[] decrypt(byte[] envelope, byte[] context) {
        try {
            if (envelope == null || envelope.length > MAX_ENVELOPE_BYTES) {
                throw new EncryptionException("Invalid envelope");
            }
            Parsed parsed = parse(envelope);
            KemKey key = keyRing.find(parsed.kid).orElseThrow(() -> new EncryptionException("Unknown key"));
            if (key.suite() != parsed.suite) {
                throw new EncryptionException("Key suite mismatch");
            }
            KeyGenerator kem = KeyGenerator.getInstance("ML-KEM", Providers.bouncyCastle());
            kem.init(new KEMExtractSpec(key.privateKey(), parsed.encapsulation, "AES", 256));
            byte[] secret = kem.generateKey().getEncoded();
            byte[] aesKey = null;
            try {
                aesKey = deriveKey(parsed.suite, secret, parsed.header);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                        new GCMParameterSpec(TAG_BITS, parsed.nonce));
                cipher.updateAAD(parsed.header);
                cipher.updateAAD(context == null ? new byte[0] : context);
                byte[] plaintext = cipher.doFinal(parsed.ciphertext);
                record(parsed.suite);
                return plaintext;
            } finally {
                Arrays.fill(secret, (byte) 0);
                if (aesKey != null) {
                    Arrays.fill(aesKey, (byte) 0);
                }
            }
        } catch (GeneralSecurityException | RuntimeException e) {
            // One generic message for every failure: malformed input, wrong key, tampering or wrong context.
            throw new EncryptionException("Decryption failed", e);
        }
    }

    /** Reads the envelope header without decrypting. */
    public EnvelopeInfo inspect(byte[] envelope) {
        Parsed parsed = parse(envelope);
        return new EnvelopeInfo(FORMAT_VERSION, parsed.suite, parsed.kid, envelope.length);
    }

    /** True when the envelope was made with an older key or suite than the current one. */
    public boolean needsReEncryption(byte[] envelope) {
        EnvelopeInfo info = inspect(envelope);
        KemKey current = keyRing.current();
        return !info.kid().equals(current.kid()) || info.suite() != current.suite();
    }

    /** Decrypts with the old key and encrypts again with the current key and suite. */
    public byte[] reEncrypt(byte[] envelope, byte[] context) {
        byte[] plaintext = decrypt(envelope, context);
        try {
            return encrypt(plaintext, context);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    // ---- strings (UTF-8 text, base64url envelopes) --------------------------------------

    public String encryptToString(String plaintext, String context) {
        byte[] bytes = utf8(plaintext);
        try {
            return Base64Url.encode(encrypt(bytes, utf8(context)));
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    public String decryptToString(String envelope, String context) {
        byte[] plaintext = decrypt(decodeEnvelope(envelope), utf8(context));
        try {
            return new String(plaintext, StandardCharsets.UTF_8);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    public EnvelopeInfo inspect(String envelope) {
        return inspect(decodeEnvelope(envelope));
    }

    public boolean needsReEncryption(String envelope) {
        return needsReEncryption(decodeEnvelope(envelope));
    }

    public String reEncrypt(String envelope, String context) {
        return Base64Url.encode(reEncrypt(decodeEnvelope(envelope), utf8(context)));
    }

    // ---- internals --------------------------------------------------------------------

    private static byte[] header(EncryptionSuite suite, String kid, byte[] encapsulation) {
        byte[] kidBytes = kid.getBytes(StandardCharsets.US_ASCII);
        if (kidBytes.length == 0 || kidBytes.length > 255) {
            throw new EncryptionException("Key ID must be 1-255 ASCII characters");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(MAGIC);
        out.write(FORMAT_VERSION);
        out.write(suite.id());
        out.write(kidBytes.length);
        out.writeBytes(kidBytes);
        out.write((encapsulation.length >>> 8) & 0xFF);
        out.write(encapsulation.length & 0xFF);
        out.writeBytes(encapsulation);
        return out.toByteArray();
    }

    private static byte[] deriveKey(EncryptionSuite suite, byte[] sharedSecret, byte[] header) {
        byte[] info = ByteBuffer.allocate(KDF_LABEL.length + header.length).put(KDF_LABEL).put(header).array();
        try {
            HKDFBytesGenerator hkdf = new HKDFBytesGenerator(suite.newKdfDigest());
            hkdf.init(new HKDFParameters(sharedSecret, null, info));
            byte[] key = new byte[32];
            hkdf.generateBytes(key, 0, key.length);
            return key;
        } finally {
            Arrays.fill(sharedSecret, (byte) 0);
            Arrays.fill(info, (byte) 0);
        }
    }

    private static Parsed parse(byte[] envelope) {
        if (envelope == null || envelope.length < MIN_HEADER || envelope.length > MAX_ENVELOPE_BYTES) {
            throw new EncryptionException("Invalid envelope");
        }
        ByteBuffer in = ByteBuffer.wrap(envelope);
        if (in.get() != MAGIC[0] || in.get() != MAGIC[1]) {
            throw new EncryptionException("Not a cryptoshift envelope");
        }
        int version = in.get() & 0xFF;
        if (version != FORMAT_VERSION) {
            throw new EncryptionException("Unsupported envelope version " + version);
        }
        EncryptionSuite suite = EncryptionSuite.fromId(in.get() & 0xFF)
                .orElseThrow(() -> new EncryptionException("Unknown encryption suite"));
        int kidLength = in.get() & 0xFF;
        if (kidLength == 0 || in.remaining() < kidLength + 2) {
            throw new EncryptionException("Truncated envelope");
        }
        byte[] kid = new byte[kidLength];
        in.get(kid);
        int encapsulationLength = ((in.get() & 0xFF) << 8) | (in.get() & 0xFF);
        if (encapsulationLength != suite.encapsulationLength()
                || in.remaining() < encapsulationLength + NONCE_LENGTH + TAG_BITS / 8) {
            throw new EncryptionException("Truncated or malformed envelope");
        }
        byte[] encapsulation = new byte[encapsulationLength];
        in.get(encapsulation);
        int headerLength = in.position();
        byte[] nonce = new byte[NONCE_LENGTH];
        in.get(nonce);
        byte[] ciphertext = new byte[in.remaining()];
        in.get(ciphertext);
        return new Parsed(Arrays.copyOf(envelope, headerLength), suite, new String(kid, StandardCharsets.US_ASCII),
                encapsulation, nonce, ciphertext);
    }

    private static byte[] decodeEnvelope(String envelope) {
        if (envelope == null || envelope.length() > MAX_BASE64_ENVELOPE_CHARS) {
            throw new EncryptionException("Decryption failed");
        }
        try {
            return Base64Url.decode(envelope);
        } catch (JwsException e) {
            throw new EncryptionException("Decryption failed", e);
        }
    }

    private static byte[] utf8(String value) {
        return value == null ? new byte[0] : value.getBytes(StandardCharsets.UTF_8);
    }

    private void record(EncryptionSuite suite) {
        if (inventory != null) {
            inventory.record(suite.kemName(), AlgorithmCategory.KEY_EXCHANGE, "data-encryption");
            inventory.record("AES-256-GCM", AlgorithmCategory.SYMMETRIC, "data-encryption");
        }
    }

    private record Parsed(byte[] header, EncryptionSuite suite, String kid, byte[] encapsulation,
                          byte[] nonce, byte[] ciphertext) {
    }
}
