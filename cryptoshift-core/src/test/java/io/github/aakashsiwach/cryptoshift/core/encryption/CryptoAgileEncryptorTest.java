package io.github.aakashsiwach.cryptoshift.core.encryption;

import io.github.aakashsiwach.cryptoshift.core.jws.Base64Url;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.charset.StandardCharsets;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class CryptoAgileEncryptorTest {

    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-06T00:00:00Z"));

    private KemKeyRing ring(EncryptionSuite suite, Path store) {
        return new KemKeyRing(suite, Duration.ofDays(90), store, clock);
    }

    @ParameterizedTest
    @EnumSource(EncryptionSuite.class)
    void roundTripsEverySuite(EncryptionSuite suite) {
        CryptoAgileEncryptor encryptor = new CryptoAgileEncryptor(ring(suite, null));

        String envelope = encryptor.encryptToString("PAN ABCDE1234F", "customers.pan:42");

        assertThat(encryptor.decryptToString(envelope, "customers.pan:42")).isEqualTo("PAN ABCDE1234F");
        assertThat(encryptor.inspect(envelope).suite()).isEqualTo(suite);
    }

    @Test
    void sameInputEncryptsDifferentlyEachTime() {
        CryptoAgileEncryptor encryptor = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, null));
        assertThat(encryptor.encryptToString("same", null)).isNotEqualTo(encryptor.encryptToString("same", null));
    }

    @Test
    void handlesEmptyAndBinaryPlaintext() {
        CryptoAgileEncryptor encryptor = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, null));
        byte[] binary = {0, 1, 2, (byte) 0xFF};

        assertThat(encryptor.decrypt(encryptor.encrypt(new byte[0], null), null)).isEmpty();
        assertThat(encryptor.decrypt(encryptor.encrypt(binary, null), null)).isEqualTo(binary);
    }

    @Test
    void wrongContextFails() {
        CryptoAgileEncryptor encryptor = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, null));
        String envelope = encryptor.encryptToString("secret", "users.ssn:1");

        assertThatThrownBy(() -> encryptor.decryptToString(envelope, "users.ssn:2"))
                .isInstanceOf(EncryptionException.class)
                .hasMessage("Decryption failed");
    }

    @Test
    void anyTamperingFails() {
        CryptoAgileEncryptor encryptor = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, null));
        byte[] envelope = encryptor.encrypt("secret".getBytes(StandardCharsets.UTF_8), null);

        // flip one bit in the encapsulation, the nonce and the ciphertext
        for (int index : new int[] {40, envelope.length - 30, envelope.length - 1}) {
            byte[] tampered = envelope.clone();
            tampered[index] ^= 0x01;
            assertThatThrownBy(() -> encryptor.decrypt(tampered, null)).isInstanceOf(EncryptionException.class);
        }
    }

    @Test
    void rejectsGarbageAndTruncatedInput() {
        CryptoAgileEncryptor encryptor = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, null));
        byte[] envelope = encryptor.encrypt("secret".getBytes(StandardCharsets.UTF_8), null);

        assertThatThrownBy(() -> encryptor.decryptToString("not-an-envelope", null)).isInstanceOf(EncryptionException.class);
        assertThatThrownBy(() -> encryptor.decrypt(new byte[] {'C', 'S', 1}, null)).isInstanceOf(EncryptionException.class);
        byte[] truncated = java.util.Arrays.copyOf(envelope, envelope.length - 20);
        assertThatThrownBy(() -> encryptor.decrypt(truncated, null)).isInstanceOf(EncryptionException.class);
    }

    @Test
    void anotherKeyRingCannotDecrypt() {
        String envelope = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, null))
                .encryptToString("secret", null);
        CryptoAgileEncryptor other = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, null));

        assertThatThrownBy(() -> other.decryptToString(envelope, null)).isInstanceOf(EncryptionException.class);
    }

    @Test
    void rotationKeepsOldDataReadableAndReEncryptMovesItForward() {
        KemKeyRing ring = ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, null);
        CryptoAgileEncryptor encryptor = new CryptoAgileEncryptor(ring);
        String old = encryptor.encryptToString("secret", "ctx");
        String oldKid = encryptor.inspect(old).kid();

        clock.advance(Duration.ofDays(91));

        assertThat(encryptor.needsReEncryption(old)).isTrue();
        assertThat(encryptor.decryptToString(old, "ctx")).isEqualTo("secret");
        String moved = encryptor.reEncrypt(old, "ctx");
        assertThat(encryptor.inspect(moved).kid()).isNotEqualTo(oldKid).isEqualTo(ring.current().kid());
        assertThat(encryptor.needsReEncryption(moved)).isFalse();
        assertThat(encryptor.decryptToString(moved, "ctx")).isEqualTo("secret");
    }

    @Test
    void upgradingSuiteKeepsOldDataReadable(@TempDir Path store) {
        String old = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, store))
                .encryptToString("secret", null);

        CryptoAgileEncryptor upgraded = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM1024_HKDF_SHA384_A256GCM, store));

        assertThat(upgraded.decryptToString(old, null)).isEqualTo("secret");
        assertThat(upgraded.needsReEncryption(old)).isTrue();
        assertThat(upgraded.inspect(upgraded.reEncrypt(old, null)).suite())
                .isEqualTo(EncryptionSuite.MLKEM1024_HKDF_SHA384_A256GCM);
    }

    @Test
    void keysSurviveRestartAndFilesArePrivate(@TempDir Path parent) throws Exception {
        Path store = parent.resolve("enc-keys");
        String envelope = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, store))
                .encryptToString("secret", null);

        CryptoAgileEncryptor restarted = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, store));
        assertThat(restarted.decryptToString(envelope, null)).isEqualTo("secret");

        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        String kid = restarted.inspect(envelope).kid();
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(store))).isEqualTo("rwx------");
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(store.resolve(kid + ".json"))))
                .isEqualTo("rw-------");
    }

    @Test
    void rejectsOversizedPlaintextAndEnvelope() {
        CryptoAgileEncryptor encryptor = new CryptoAgileEncryptor(
                ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, null));
        byte[] oversized = new byte[CryptoAgileEncryptor.MAX_PLAINTEXT_BYTES + 1];
        assertThatThrownBy(() -> encryptor.encrypt(oversized, null))
                .isInstanceOf(EncryptionException.class)
                .hasMessageContaining("maximum supported size");
        byte[] oversizedEnvelope = new byte[CryptoAgileEncryptor.MAX_ENVELOPE_BYTES + 1];
        assertThatThrownBy(() -> encryptor.decrypt(oversizedEnvelope, null))
                .isInstanceOf(EncryptionException.class)
                .hasMessage("Decryption failed");
    }

    @Test
    void rejectsCorruptStoredEncryptionKey(@TempDir Path store) throws Exception {
        CryptoAgileEncryptor encryptor = new CryptoAgileEncryptor(
                ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, store));
        String envelope = encryptor.encryptToString("persisted", null);
        String kid = encryptor.inspect(envelope).kid();
        Files.writeString(store.resolve(kid + ".json"), "{");

        assertThatThrownBy(() -> ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, store))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Unreadable encryption key file");
    }

    @Test
    void envelopeHasDocumentedLayout() {
        CryptoAgileEncryptor encryptor = new CryptoAgileEncryptor(ring(EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM, null));
        byte[] envelope = Base64Url.decode(encryptor.encryptToString("hi", null));

        assertThat(envelope[0]).isEqualTo((byte) 'C');
        assertThat(envelope[1]).isEqualTo((byte) 'S');
        assertThat(envelope[2]).isEqualTo((byte) CryptoAgileEncryptor.FORMAT_VERSION);
        assertThat(envelope[3]).isEqualTo((byte) EncryptionSuite.MLKEM768_HKDF_SHA256_A256GCM.id());
        // header (5 + 22-char kid + 2 + 1088) + nonce 12 + ciphertext 2 + tag 16
        assertThat(envelope).hasSize(5 + 22 + 2 + 1088 + 12 + 2 + 16);
    }

    static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration duration) {
            now = now.plus(duration);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
