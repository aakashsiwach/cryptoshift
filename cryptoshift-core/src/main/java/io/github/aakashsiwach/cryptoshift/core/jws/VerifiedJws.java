package io.github.aakashsiwach.cryptoshift.core.jws;

import java.util.Map;

/**
 * A JWS whose signature has been verified.
 *
 * @param header protected header
 * @param claims JSON payload as a map (timestamps are still numbers)
 * @param key    the key that verified the signature
 */
public record VerifiedJws(Map<String, Object> header, Map<String, Object> claims, MlDsaKey key) {
}
