package io.github.aakashsiwach.cryptoshift.core.jws;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Compact JWS signing and verification with ML-DSA (pure mode, empty context),
 * following RFC 9964.
 */
public final class MlDsaJws {

    /**
     * Upper bound on accepted token length. An ML-DSA-87 token with a modest payload is about 7 KB;
     * anything far larger is rejected before parsing to limit resource use.
     */
    public static final int MAX_TOKEN_LENGTH = 32 * 1024;

    /** Duplicate JSON members are rejected so a header cannot carry two different "alg" values. */
    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();
    private static final TypeReference<LinkedHashMap<String, Object>> MAP = new TypeReference<>() {
    };
    private static final String JCA_ALGORITHM = "ML-DSA";

    private MlDsaJws() {
    }

    /**
     * Signs the claims. {@code alg} and {@code kid} always come from the key; other
     * header parameters may be supplied in {@code extraHeaders}.
     */
    public static String sign(Map<String, Object> extraHeaders, Map<String, Object> claims, MlDsaKey key) {
        if (!key.canSign()) {
            throw new JwsException("Key " + key.kid() + " has no private key");
        }
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", key.algorithm().joseName());
        header.put("kid", key.kid());
        if (extraHeaders != null) {
            extraHeaders.forEach(header::putIfAbsent);
        }
        header.putIfAbsent("typ", "JWT");

        String signingInput = Base64Url.encode(json(header)) + "." + Base64Url.encode(json(jsonReady(claims)));
        try {
            Signature signer = Signature.getInstance(JCA_ALGORITHM, Providers.bouncyCastle());
            signer.initSign(key.privateKey());
            signer.update(signingInput.getBytes(StandardCharsets.US_ASCII));
            return signingInput + "." + Base64Url.encode(signer.sign());
        } catch (GeneralSecurityException e) {
            throw new JwsException("ML-DSA signing failed", e);
        }
    }

    /** Verifies the token against the keys the ring currently accepts. */
    public static VerifiedJws verify(String token, MlDsaKeyRing keyRing) {
        String[] parts = split(token);
        Map<String, Object> header = readObject(Base64Url.decode(parts[0]), "header");

        if (header.containsKey("crit")) {
            throw new JwsException("Unsupported critical header parameters");
        }
        String alg = header.get("alg") instanceof String s ? s : null;
        MlDsaAlgorithm algorithm = MlDsaAlgorithm.fromJoseName(alg)
                .orElseThrow(() -> new JwsException("Not an ML-DSA token: alg=" + alg));

        List<MlDsaKey> candidates = header.get("kid") instanceof String kid
                ? keyRing.find(kid).map(List::of).orElse(List.of())
                : keyRing.verificationKeys();

        byte[] signingInput = (parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII);
        byte[] signature = Base64Url.decode(parts[2]);
        for (MlDsaKey key : candidates) {
            // The key decides the algorithm; a header cannot switch it (no algorithm confusion).
            if (key.algorithm() != algorithm) {
                continue;
            }
            if (verifySignature(key, signingInput, signature)) {
                Map<String, Object> claims = readObject(Base64Url.decode(parts[1]), "payload");
                return new VerifiedJws(header, claims, key);
            }
        }
        throw new JwsException(candidates.isEmpty() ? "No matching verification key" : "Signature verification failed");
    }

    /** Parses the protected header without verifying anything. */
    public static Map<String, Object> parseHeader(String token) {
        return readObject(Base64Url.decode(split(token)[0]), "header");
    }

    private static boolean verifySignature(MlDsaKey key, byte[] signingInput, byte[] signature) {
        try {
            Signature verifier = Signature.getInstance(JCA_ALGORITHM, Providers.bouncyCastle());
            verifier.initVerify(key.publicKey());
            verifier.update(signingInput);
            return verifier.verify(signature);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static String[] split(String token) {
        if (token == null) {
            throw new JwsException("Token is null");
        }
        if (token.length() > MAX_TOKEN_LENGTH) {
            throw new JwsException("Token exceeds " + MAX_TOKEN_LENGTH + " characters");
        }
        String[] parts = token.split("\\.", -1);
        if (parts.length != 3 || parts[0].isEmpty() || parts[2].isEmpty()) {
            throw new JwsException("Not a compact JWS");
        }
        return parts;
    }

    private static Map<String, Object> readObject(byte[] bytes, String what) {
        try {
            Map<String, Object> map = MAPPER.readValue(bytes, MAP);
            if (map == null) {
                throw new JwsException("Empty JWS " + what);
            }
            return map;
        } catch (IOException e) {
            throw new JwsException("JWS " + what + " is not a JSON object", e);
        }
    }

    private static byte[] json(Object value) {
        try {
            return MAPPER.writeValueAsBytes(value);
        } catch (IOException e) {
            throw new JwsException("Could not serialise JWS content", e);
        }
    }

    /** Converts values JWT libraries commonly use (Instant, URL) into JSON-native types. */
    static Map<String, Object> jsonReady(Map<String, Object> claims) {
        Map<String, Object> out = new LinkedHashMap<>();
        claims.forEach((name, value) -> out.put(name, jsonValue(value)));
        return out;
    }

    private static Object jsonValue(Object value) {
        if (value instanceof Instant instant) {
            return instant.getEpochSecond();
        }
        if (value instanceof URL || value instanceof URI) {
            return value.toString();
        }
        if (value instanceof Collection<?> collection) {
            List<Object> list = new ArrayList<>(collection.size());
            collection.forEach(item -> list.add(jsonValue(item)));
            return list;
        }
        return value;
    }
}
