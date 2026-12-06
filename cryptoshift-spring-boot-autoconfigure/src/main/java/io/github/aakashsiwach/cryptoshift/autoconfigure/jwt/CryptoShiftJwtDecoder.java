package io.github.aakashsiwach.cryptoshift.autoconfigure.jwt;

import io.github.aakashsiwach.cryptoshift.core.inventory.CryptoInventory;
import io.github.aakashsiwach.cryptoshift.core.jws.JwsException;
import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaAlgorithm;
import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaJws;
import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaKeyRing;
import io.github.aakashsiwach.cryptoshift.core.jws.VerifiedJws;
import io.github.aakashsiwach.cryptoshift.core.policy.AlgorithmCategory;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;

import java.time.Clock;
import java.time.LocalDate;
import java.util.Collections;
import java.util.Map;
import java.util.Set;

/**
 * Spring Security {@link JwtDecoder} for the migration period.
 *
 * <ul>
 *   <li>ML-DSA tokens are verified against the key ring.</li>
 *   <li>Tokens whose {@code alg} is in the legacy list go to the {@link LegacyJwtDecoder}
 *       until {@code legacyUntil}.</li>
 *   <li>Everything else is rejected, including {@code alg: none}.</li>
 * </ul>
 */
public class CryptoShiftJwtDecoder implements JwtDecoder {

    private static final Converter<Map<String, Object>, Map<String, Object>> CLAIMS =
            MappedJwtClaimSetConverter.withDefaults(Collections.emptyMap());

    private final MlDsaKeyRing keyRing;
    private final JwtDecoder legacyDecoder;
    private final Set<String> legacyAlgorithms;
    private final LocalDate legacyUntil;
    private final OAuth2TokenValidator<Jwt> validator;
    private final CryptoInventory inventory;
    private final Clock clock;

    public CryptoShiftJwtDecoder(MlDsaKeyRing keyRing, JwtDecoder legacyDecoder, Set<String> legacyAlgorithms,
                                 LocalDate legacyUntil, OAuth2TokenValidator<Jwt> validator,
                                 CryptoInventory inventory, Clock clock) {
        this.keyRing = keyRing;
        this.legacyDecoder = legacyDecoder;
        this.legacyAlgorithms = Set.copyOf(legacyAlgorithms);
        this.legacyUntil = legacyUntil;
        this.validator = validator;
        this.inventory = inventory;
        this.clock = clock;
    }

    @Override
    public Jwt decode(String token) throws JwtException {
        Map<String, Object> header;
        try {
            header = MlDsaJws.parseHeader(token);
        } catch (JwsException e) {
            throw new BadJwtException("Malformed JWT: " + e.getMessage(), e);
        }
        String alg = header.get("alg") instanceof String s ? s : null;

        if (MlDsaAlgorithm.fromJoseName(alg).isPresent()) {
            return decodeMlDsa(token, alg);
        }
        if (alg != null && legacyAlgorithms.contains(alg)) {
            return decodeLegacy(token, alg);
        }
        throw new BadJwtException("JWT algorithm '" + alg + "' is not accepted by the cryptoshift policy");
    }

    private Jwt decodeMlDsa(String token, String alg) {
        VerifiedJws verified;
        try {
            verified = MlDsaJws.verify(token, keyRing);
        } catch (JwsException e) {
            throw new BadJwtException("Invalid ML-DSA JWT: " + e.getMessage(), e);
        }
        Map<String, Object> claims = CLAIMS.convert(verified.claims());
        Jwt jwt = Jwt.withTokenValue(token)
                .headers(h -> h.putAll(verified.header()))
                .claims(c -> c.putAll(claims))
                .build();
        OAuth2TokenValidatorResult result = validator.validate(jwt);
        if (result.hasErrors()) {
            String description = result.getErrors().iterator().next().getDescription();
            throw new JwtValidationException("JWT validation failed: " + description, result.getErrors());
        }
        inventory.record(alg, AlgorithmCategory.SIGNATURE, "jwt-decoder");
        return jwt;
    }

    private Jwt decodeLegacy(String token, String alg) {
        if (legacyDecoder == null) {
            throw new BadJwtException("No legacy decoder configured for " + alg
                    + ". Define a LegacyJwtDecoder bean or set spring.security.oauth2.resourceserver.jwt.jwk-set-uri.");
        }
        if (legacyUntil != null && LocalDate.now(clock).isAfter(legacyUntil)) {
            throw new BadJwtException("Legacy JWT algorithm " + alg + " is no longer accepted (cryptoshift.jwt.legacy-until="
                    + legacyUntil + ")");
        }
        Jwt jwt = legacyDecoder.decode(token);
        // A custom LegacyJwtDecoder is not required to install CryptoShift's validator.
        // Apply the same issuer/expiry/custom validation policy to both decoding paths.
        OAuth2TokenValidatorResult result = validator.validate(jwt);
        if (result.hasErrors()) {
            String description = result.getErrors().iterator().next().getDescription();
            throw new JwtValidationException("JWT validation failed: " + description, result.getErrors());
        }
        inventory.record(alg, AlgorithmCategory.SIGNATURE, "jwt-decoder (legacy)");
        return jwt;
    }
}
