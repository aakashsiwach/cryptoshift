package io.github.aakashsiwach.cryptoshift.core.jws;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

class MlDsaJwsTest {

    private final MutableClock clock = new MutableClock(Instant.parse("2026-12-06T00:00:00Z"));

    private MlDsaKeyRing ring(MlDsaAlgorithm algorithm, Path store) {
        return new MlDsaKeyRing(algorithm, Duration.ofDays(30), Duration.ofDays(1), store, clock);
    }

    @Test
    void signsAndVerifies() {
        MlDsaKeyRing ring = ring(MlDsaAlgorithm.ML_DSA_65, null);
        String token = MlDsaJws.sign(Map.of(), Map.of("sub", "aakash", "iat", clock.instant()), ring.current());

        VerifiedJws verified = MlDsaJws.verify(token, ring);

        assertThat(verified.header()).containsEntry("alg", "ML-DSA-65").containsEntry("typ", "JWT");
        assertThat(verified.header().get("kid")).isEqualTo(ring.current().kid());
        assertThat(verified.claims()).containsEntry("sub", "aakash");
        assertThat(((Number) verified.claims().get("iat")).longValue()).isEqualTo(clock.instant().getEpochSecond());
    }

    @Test
    void headerCannotOverrideAlgOrKid() {
        MlDsaKeyRing ring = ring(MlDsaAlgorithm.ML_DSA_44, null);
        String token = MlDsaJws.sign(Map.of("alg", "none", "kid", "attacker"), Map.of("sub", "x"), ring.current());

        assertThat(MlDsaJws.parseHeader(token)).containsEntry("alg", "ML-DSA-44")
                .containsEntry("kid", ring.current().kid());
    }

    @Test
    void rejectsTamperedPayload() {
        MlDsaKeyRing ring = ring(MlDsaAlgorithm.ML_DSA_65, null);
        String token = MlDsaJws.sign(Map.of(), Map.of("sub", "aakash"), ring.current());
        String[] parts = token.split("\\.");
        String forged = parts[0] + "." + Base64Url.encode("{\"sub\":\"admin\"}".getBytes()) + "." + parts[2];

        assertThatThrownBy(() -> MlDsaJws.verify(forged, ring)).isInstanceOf(JwsException.class);
    }

    @Test
    void rejectsTokenFromAnotherKeyRing() {
        String token = MlDsaJws.sign(Map.of(), Map.of("sub", "x"), ring(MlDsaAlgorithm.ML_DSA_65, null).current());

        assertThatThrownBy(() -> MlDsaJws.verify(token, ring(MlDsaAlgorithm.ML_DSA_65, null)))
                .isInstanceOf(JwsException.class);
    }

    @Test
    void rejectsNonMlDsaAlgorithm() {
        MlDsaKeyRing ring = ring(MlDsaAlgorithm.ML_DSA_65, null);
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\"}".getBytes());
        assertThatThrownBy(() -> MlDsaJws.verify(header + ".e30.c2ln", ring)).isInstanceOf(JwsException.class);
    }

    @Test
    void rejectsDuplicateHeaderParameters() {
        MlDsaKeyRing ring = ring(MlDsaAlgorithm.ML_DSA_65, null);
        String token = MlDsaJws.sign(Map.of(), Map.of("sub", "x"), ring.current());
        String[] parts = token.split("\\.");
        String duplicated = Base64Url.encode(
                ("{\"alg\":\"ML-DSA-65\",\"kid\":\"" + ring.current().kid() + "\",\"alg\":\"none\"}").getBytes());

        assertThatThrownBy(() -> MlDsaJws.verify(duplicated + "." + parts[1] + "." + parts[2], ring))
                .isInstanceOf(JwsException.class);
    }

    @Test
    void rejectsOversizedTokens() {
        MlDsaKeyRing ring = ring(MlDsaAlgorithm.ML_DSA_65, null);
        String huge = "a".repeat(MlDsaJws.MAX_TOKEN_LENGTH) + ".b.c";

        assertThatThrownBy(() -> MlDsaJws.verify(huge, ring))
                .isInstanceOf(JwsException.class)
                .hasMessageContaining("exceeds");
    }

    @Test
    void storedKeyFilesAreOwnerOnly(@TempDir Path parent) throws Exception {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        Path store = parent.resolve("keys");
        MlDsaKey key = ring(MlDsaAlgorithm.ML_DSA_65, store).current();

        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(store))).isEqualTo("rwx------");
        assertThat(PosixFilePermissions.toString(Files.getPosixFilePermissions(store.resolve(key.kid() + ".json"))))
                .isEqualTo("rw-------");
    }

    @Test
    void retiredKeyVerifiesOnlyWithinRetention() {
        MlDsaKeyRing ring = ring(MlDsaAlgorithm.ML_DSA_65, null);
        String oldToken = MlDsaJws.sign(Map.of(), Map.of("sub", "x"), ring.current());

        clock.advance(Duration.ofDays(31)); // forces rotation on next current()
        MlDsaKey newKey = ring.current();
        assertThat(newKey.kid()).isNotEqualTo(MlDsaJws.parseHeader(oldToken).get("kid"));
        assertThat(MlDsaJws.verify(oldToken, ring).claims()).containsEntry("sub", "x");

        clock.advance(Duration.ofDays(2)); // past the 1-day retention
        assertThatThrownBy(() -> MlDsaJws.verify(oldToken, ring)).isInstanceOf(JwsException.class);
    }

    @Test
    void keysSurviveRestartWhenStored(@TempDir Path store) {
        MlDsaKeyRing first = ring(MlDsaAlgorithm.ML_DSA_65, store);
        String token = MlDsaJws.sign(Map.of(), Map.of("sub", "x"), first.current());

        MlDsaKeyRing restarted = ring(MlDsaAlgorithm.ML_DSA_65, store);

        assertThat(MlDsaJws.verify(token, restarted).claims()).containsEntry("sub", "x");
        assertThat(restarted.current().kid()).isEqualTo(first.current().kid());
    }

    @Test
    void changingAlgorithmRotatesButKeepsOldKeyForVerification(@TempDir Path store) {
        String token = MlDsaJws.sign(Map.of(), Map.of("sub", "x"), ring(MlDsaAlgorithm.ML_DSA_65, store).current());

        MlDsaKeyRing upgraded = ring(MlDsaAlgorithm.ML_DSA_87, store);

        assertThat(upgraded.current().algorithm()).isEqualTo(MlDsaAlgorithm.ML_DSA_87);
        assertThat(MlDsaJws.verify(token, upgraded).key().algorithm()).isEqualTo(MlDsaAlgorithm.ML_DSA_65);
    }

    @Test
    void rejectsCorruptStoredSigningKey(@TempDir Path store) throws Exception {
        MlDsaKey key = ring(MlDsaAlgorithm.ML_DSA_65, store).current();
        Files.writeString(store.resolve(key.kid() + ".json"), "{");

        assertThatThrownBy(() -> ring(MlDsaAlgorithm.ML_DSA_65, store))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("Unreadable signing key file");
    }

    @Test
    void rejectsNonPositiveKeyRetention(@TempDir Path store) {
        assertThatThrownBy(() -> new MlDsaKeyRing(MlDsaAlgorithm.ML_DSA_65,
                Duration.ofDays(30), Duration.ZERO, store, clock))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("retention must be positive");
    }

    @Test
    void publicJwkFollowsRfc9964AndHasNoPrivateMaterial() {
        MlDsaKey key = ring(MlDsaAlgorithm.ML_DSA_65, null).current();
        Map<String, Object> jwk = key.toPublicJwk();

        assertThat(jwk).containsEntry("kty", "AKP").containsEntry("alg", "ML-DSA-65").containsKey("pub")
                .doesNotContainKey("priv");
        // ML-DSA-65 public keys are 1952 bytes (FIPS 204).
        assertThat(Base64Url.decode((String) jwk.get("pub"))).hasSize(1952);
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
