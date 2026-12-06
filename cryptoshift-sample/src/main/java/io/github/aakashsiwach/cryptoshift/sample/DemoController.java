package io.github.aakashsiwach.cryptoshift.sample;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;

@RestController
public class DemoController {

    private final JwtEncoder mlDsaEncoder;
    private final JwtEncoder legacyEncoder;

    /**
     * @param mlDsaEncoder the encoder cryptoshift auto-configures (ML-DSA)
     * @param legacyRsaKey the "old identity provider" key, used only to mint RS256 demo tokens
     */
    public DemoController(JwtEncoder mlDsaEncoder, RSAKey legacyRsaKey) {
        this.mlDsaEncoder = mlDsaEncoder;
        this.legacyEncoder = new NimbusJwtEncoder(new ImmutableJWKSet<SecurityContext>(new JWKSet(legacyRsaKey)));
    }

    /** New tokens: post-quantum ML-DSA. */
    @PostMapping("/token")
    public Map<String, Object> token(@RequestParam(defaultValue = "demo-user") String user) {
        Jwt jwt = mlDsaEncoder.encode(JwtEncoderParameters.from(claims(user)));
        return response(jwt);
    }

    /** Old tokens: RS256, as an existing identity provider would issue. */
    @PostMapping("/token/legacy")
    public Map<String, Object> legacyToken(@RequestParam(defaultValue = "demo-user") String user) {
        JwsHeader header = JwsHeader.with(SignatureAlgorithm.RS256).keyId("legacy-rsa").build();
        Jwt jwt = legacyEncoder.encode(JwtEncoderParameters.from(header, claims(user)));
        return response(jwt);
    }

    /** Protected endpoint: accepts both kinds of token during the migration window. */
    @GetMapping("/hello")
    public Map<String, Object> hello(@AuthenticationPrincipal Jwt jwt) {
        return Map.of(
                "message", "Hello " + jwt.getSubject(),
                "signedWith", String.valueOf(jwt.getHeaders().get("alg")));
    }

    private static JwtClaimsSet claims(String user) {
        Instant now = Instant.now();
        return JwtClaimsSet.builder()
                .issuer("cryptoshift-sample")
                .subject(user)
                .issuedAt(now)
                .expiresAt(now.plus(Duration.ofMinutes(15)))
                .claim("scope", "read")
                .build();
    }

    private static Map<String, Object> response(Jwt jwt) {
        return Map.of(
                "access_token", jwt.getTokenValue(),
                "token_type", "Bearer",
                "alg", String.valueOf(jwt.getHeaders().get("alg")),
                "length", jwt.getTokenValue().length());
    }
}
