package io.github.aakashsiwach.cryptoshift.core.encryption;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.github.aakashsiwach.cryptoshift.core.internal.SecureFiles;
import io.github.aakashsiwach.cryptoshift.core.jws.Base64Url;
import io.github.aakashsiwach.cryptoshift.core.jws.Providers;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Data-encryption keys with rotation.
 *
 * <p>Unlike signing keys, encryption keys are <b>never deleted automatically</b>: data encrypted
 * years ago must still decrypt. New data always uses {@link #current()}; old data can be moved to
 * the current key with {@link CryptoAgileEncryptor#reEncrypt}. Without a store directory, keys
 * live in memory only and anything encrypted is lost on restart, so always configure one outside tests.
 */
public final class KemKeyRing {

    private static final Logger log = LoggerFactory.getLogger(KemKeyRing.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final TypeReference<LinkedHashMap<String, Object>> MAP = new TypeReference<>() {
    };

    private final EncryptionSuite suite;
    private final Duration rotationPeriod;
    private final Path storeDirectory;
    private final Clock clock;
    private final List<KemKey> keys = new ArrayList<>();

    public KemKeyRing(EncryptionSuite suite, Duration rotationPeriod, Path storeDirectory, Clock clock) {
        this.suite = Objects.requireNonNull(suite, "suite");
        this.rotationPeriod = Objects.requireNonNull(rotationPeriod, "rotationPeriod");
        this.storeDirectory = storeDirectory;
        this.clock = Objects.requireNonNull(clock, "clock");
        if (rotationPeriod.isNegative() || rotationPeriod.isZero()) {
            throw new IllegalArgumentException("rotationPeriod must be positive");
        }
        if (storeDirectory != null) {
            load();
        }
    }

    public EncryptionSuite suite() {
        return suite;
    }

    public boolean isPersistent() {
        return storeDirectory != null;
    }

    /** The key new data is encrypted with. Rotates when too old or when the configured suite changed. */
    public synchronized KemKey current() {
        KemKey latest = keys.isEmpty() ? null : keys.get(keys.size() - 1);
        if (latest == null
                || latest.suite() != suite
                || !latest.createdAt().plus(rotationPeriod).isAfter(clock.instant())) {
            return rotate();
        }
        return latest;
    }

    /** Creates a new current key immediately. Older keys stay available for decryption. */
    public synchronized KemKey rotate() {
        KemKey key = KemKey.generate(suite, clock.instant());
        if (storeDirectory != null) {
            persist(key);
        }
        keys.add(key);
        log.info("cryptoshift: new {} encryption key {}", suite.displayName(), key.kid());
        return key;
    }

    public synchronized Optional<KemKey> find(String kid) {
        return keys.stream().filter(k -> k.kid().equals(kid)).findFirst();
    }

    /** All keys, oldest first. */
    public synchronized List<KemKey> keys() {
        return List.copyOf(keys);
    }

    // ---- persistence -------------------------------------------------------------------

    private void persist(KemKey key) {
        Map<String, Object> json = new LinkedHashMap<>();
        json.put("kid", key.kid());
        json.put("suite", key.suite().name());
        json.put("createdAt", key.createdAt().toString());
        json.put("publicKey", Base64Url.encode(key.publicKey().getEncoded()));
        json.put("privateKey", Base64Url.encode(key.privateKey().getEncoded()));
        try {
            SecureFiles.createPrivateDirectory(storeDirectory);
            SecureFiles.writeNewPrivateFile(storeDirectory.resolve(key.kid() + ".json"), MAPPER.writeValueAsBytes(json));
        } catch (IOException e) {
            throw new UncheckedIOException("Could not store encryption key in " + storeDirectory, e);
        }
    }

    private void load() {
        try {
            SecureFiles.createPrivateDirectory(storeDirectory);
            KeyFactory factory = KeyFactory.getInstance("ML-KEM", Providers.bouncyCastle());
            try (DirectoryStream<Path> files = Files.newDirectoryStream(storeDirectory, "*.json")) {
                for (Path file : files) {
                    try {
                        SecureFiles.verifyPrivateFile(file);
                        Map<String, Object> json = MAPPER.readValue(file.toFile(), MAP);
                        EncryptionSuite fileSuite = EncryptionSuite.valueOf((String) json.get("suite"));
                        PublicKey publicKey = factory.generatePublic(
                                new X509EncodedKeySpec(Base64Url.decode((String) json.get("publicKey"))));
                        PrivateKey privateKey = factory.generatePrivate(
                                new PKCS8EncodedKeySpec(Base64Url.decode((String) json.get("privateKey"))));
                        keys.add(new KemKey((String) json.get("kid"), fileSuite,
                                Instant.parse((String) json.get("createdAt")), publicKey, privateKey));
                    } catch (RuntimeException | IOException | GeneralSecurityException e) {
                        // Do not silently continue past an unreadable encryption key: data would become undecryptable.
                        throw new IllegalStateException("Unreadable encryption key file " + file, e);
                    }
                }
            }
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Could not load encryption keys from " + storeDirectory, e);
        }
        keys.sort(Comparator.comparing(KemKey::createdAt));
        log.info("cryptoshift: loaded {} encryption key(s) from {}", keys.size(), storeDirectory);
    }
}
