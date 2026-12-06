package io.github.aakashsiwach.cryptoshift.autoconfigure.jwt;

import io.github.aakashsiwach.cryptoshift.core.inventory.CryptoInventory;
import io.github.aakashsiwach.cryptoshift.core.jws.JwsException;
import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaJws;
import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaKey;
import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaKeyRing;
import io.github.aakashsiwach.cryptoshift.core.policy.AlgorithmCategory;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtEncodingException;
import org.springframework.util.Assert;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Spring Security {@link JwtEncoder} that signs with the current ML-DSA key.
 * The algorithm and key ID always come from the key ring; header values for them are ignored.
 */
public class CryptoShiftJwtEncoder implements JwtEncoder {

    /** Header parameters that would point verifiers at other keys; never copied from callers. */
    private static final List<String> IGNORED_HEADERS = List.of("alg", "kid", "jku", "jwk", "x5u", "x5c", "x5t", "x5t#S256");

    private final MlDsaKeyRing keyRing;
    private final CryptoInventory inventory;

    public CryptoShiftJwtEncoder(MlDsaKeyRing keyRing, CryptoInventory inventory) {
        this.keyRing = keyRing;
        this.inventory = inventory;
    }

    @Override
    public Jwt encode(JwtEncoderParameters parameters) throws JwtEncodingException {
        Assert.notNull(parameters, "parameters cannot be null");
        JwtClaimsSet claims = parameters.getClaims();

        Map<String, Object> extraHeaders = new LinkedHashMap<>();
        JwsHeader header = parameters.getJwsHeader();
        if (header != null) {
            extraHeaders.putAll(header.getHeaders());
            IGNORED_HEADERS.forEach(extraHeaders::remove);
        }

        MlDsaKey key = keyRing.current();
        try {
            String token = MlDsaJws.sign(extraHeaders, claims.getClaims(), key);
            inventory.record(key.algorithm().joseName(), AlgorithmCategory.SIGNATURE, "jwt-encoder");
            return new Jwt(token, claims.getIssuedAt(), claims.getExpiresAt(), MlDsaJws.parseHeader(token),
                    claims.getClaims());
        } catch (JwsException e) {
            throw new JwtEncodingException("ML-DSA JWT encoding failed: " + e.getMessage(), e);
        }
    }
}
