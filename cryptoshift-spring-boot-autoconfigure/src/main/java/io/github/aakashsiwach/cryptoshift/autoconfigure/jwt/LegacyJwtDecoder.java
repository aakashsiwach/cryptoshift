package io.github.aakashsiwach.cryptoshift.autoconfigure.jwt;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;

/**
 * Verifies classical tokens (e.g. RS256 from your existing identity provider) while you migrate.
 * Define a bean of this type to plug in your current decoder; cryptoshift routes every token
 * whose {@code alg} is listed in {@code cryptoshift.jwt.also-accept} to it.
 *
 * <p>Intentionally not a {@code JwtDecoder}, so declaring one does not replace cryptoshift's decoder.
 */
@FunctionalInterface
public interface LegacyJwtDecoder {

    Jwt decode(String token) throws JwtException;
}
