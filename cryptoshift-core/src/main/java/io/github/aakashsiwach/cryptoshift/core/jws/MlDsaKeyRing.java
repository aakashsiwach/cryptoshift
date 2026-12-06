package io.github.aakashsiwach.cryptoshift.core.jws;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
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
 * Signing keys with rotation.
 *
 * <ul>
 *   <li>{@link #current()} returns the signing key, rotating when it is older than the rotation period
 *       or when the configured algorithm changed (e.g. ML-DSA-65 to ML-DSA-87).</li>
 *   <li>A retired key keeps verifying tokens for the retention period, so tokens issued just
 *       before a rotation stay valid. Set retention to at least your longest token lifetime.</li>
 *   <li>With a store directory, keys survive restarts and can be shared by instances that mount
 *       the same directory. Without one, keys live in memory only.</li>
 * </ul>
 */
public final class MlDsaKeyRing {

    private static final Logger log = LoggerFactory.getLogger(MlDsaKeyRing.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final TypeReference<LinkedHashMap<String, Object>> MAP = new TypeReference<>() {
    };

    private final MlDsaAlgorithm algorithm;
    private final Duration rotationPeriod;
    private final Duration retention;
    private final Path storeDirectory;
    private final Clock clock;
    private final List<MlDsaKey> keys = new ArrayList<>();

    public MlDsaKeyRing(MlDsaAlgorithm algorithm, Duration rotationPeriod, Duration retention,
                        Path storeDirectory, Clock clock) {
        this.algorithm = Objects.requireNonNull(algorithm, "algorithm");
        this.rotationPeriod = Objects.requireNonNull(rotationPeriod, "rotationPeriod");
        this.retention = Objects.requireNonNull(retention, "retention");
        this.storeDirectory = storeDirectory;
        this.clock = Objects.requireNonNull(clock, "clock");
        if (rotationPeriod.isNegative() || rotationPeriod.isZero()) {
            throw new IllegalArgumentException("rotationPeriod must be positive");
        }
        if (storeDirectory != null) {
            load();
        }
    }

    public MlDsaAlgorithm algorithm() {
        return algorithm;
    }

    /** The key to sign with now. */
    public synchronized MlDsaKey current() {
        Instant now = clock.instant();
        MlDsaKey latest = keys.isEmpty() ? null : keys.get(keys.size() - 1);
        if (latest == null
                || latest.algorithm() != algorithm
                || !latest.canSign()
                || !latest.createdAt().plus(rotationPeriod).isAfter(now)) {
            return rotate();
        }
        return latest;
    }

    /** Creates a new signing key immediately. */
    public synchronized MlDsaKey rotate() {
        MlDsaKey key = MlDsaKey.generate(algorithm, clock.instant());
        keys.add(key);
        if (storeDirectory != null) {
            persist(key);
        }
        prune();
        log.info("cryptoshift: new {} signing key {}", algorithm.joseName(), key.kid());
        return key;
    }

    /** Keys that may still verify tokens: the current key plus retired keys inside the retention window. */
    public synchronized List<MlDsaKey> verificationKeys() {
        Instant now = clock.instant();
        List<MlDsaKey> out = new ArrayList<>();
        for (int i = 0; i < keys.size(); i++) {
            Instant retiredAt = i + 1 < keys.size() ? keys.get(i + 1).createdAt() : null;
            if (retiredAt == null || retiredAt.plus(retention).isAfter(now)) {
                out.add(keys.get(i));
            }
        }
        return out;
    }

    public Optional<MlDsaKey> find(String kid) {
        return verificationKeys().stream().filter(k -> k.kid().equals(kid)).findFirst();
    }

    private void prune() {
        List<MlDsaKey> keep = verificationKeys();
        for (MlDsaKey key : List.copyOf(keys)) {
            if (!keep.contains(key)) {
                keys.remove(key);
                if (storeDirectory != null) {
                    try {
                        Files.deleteIfExists(fileFor(key.kid()));
                    } catch (IOException e) {
                        log.warn("cryptoshift: could not delete retired key file for {}", key.kid(), e);
                    }
                }
            }
        }
    }

    // ---- persistence -------------------------------------------------------------------

    private Path fileFor(String kid) {
        return storeDirectory.resolve(kid + ".json");
    }

    private void persist(MlDsaKey key) {
        Map<String, Object> json = new LinkedHashMap<>();
        json.put("kid", key.kid());
        json.put("alg", key.algorithm().joseName());
        json.put("createdAt", key.createdAt().toString());
        json.put("publicKey", Base64Url.encode(key.publicKey().getEncoded()));
        json.put("privateKey", Base64Url.encode(key.privateKey().getEncoded()));
        Path file = fileFor(key.kid());
        try {
            createStoreDirectory();
            // Create the file with owner-only permissions before any key bytes are written,
            // so the private key is never readable by other users, even briefly.
            if (isPosix()) {
                Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
            } else {
                Files.createFile(file);
            }
            Files.write(file, MAPPER.writeValueAsBytes(json), StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not store signing key in " + storeDirectory, e);
        }
    }

    private static boolean isPosix() {
        return FileSystems.getDefault().supportedFileAttributeViews().contains("posix");
    }

    private void createStoreDirectory() throws IOException {
        if (Files.isDirectory(storeDirectory)) {
            return;
        }
        if (isPosix()) {
            Files.createDirectories(storeDirectory,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        } else {
            Files.createDirectories(storeDirectory);
        }
    }

    private void load() {
        try {
            createStoreDirectory();
            try (DirectoryStream<Path> files = Files.newDirectoryStream(storeDirectory, "*.json")) {
                KeyFactory factory = KeyFactory.getInstance("ML-DSA", Providers.bouncyCastle());
                for (Path file : files) {
                    try {
                        Map<String, Object> json = MAPPER.readValue(file.toFile(), MAP);
                        MlDsaAlgorithm alg = MlDsaAlgorithm.fromJoseName((String) json.get("alg"))
                                .orElseThrow(() -> new JwsException("Unknown algorithm in " + file));
                        PublicKey publicKey = factory.generatePublic(
                                new X509EncodedKeySpec(Base64Url.decode((String) json.get("publicKey"))));
                        PrivateKey privateKey = factory.generatePrivate(
                                new PKCS8EncodedKeySpec(Base64Url.decode((String) json.get("privateKey"))));
                        keys.add(new MlDsaKey((String) json.get("kid"), alg,
                                Instant.parse((String) json.get("createdAt")), publicKey, privateKey));
                    } catch (RuntimeException | IOException | GeneralSecurityException e) {
                        log.warn("cryptoshift: skipping unreadable key file {}", file, e);
                    }
                }
            }
        } catch (IOException | GeneralSecurityException e) {
            throw new IllegalStateException("Could not load signing keys from " + storeDirectory, e);
        }
        keys.sort(Comparator.comparing(MlDsaKey::createdAt));
        prune();
        log.info("cryptoshift: loaded {} signing key(s) from {}", keys.size(), storeDirectory);
    }
}
