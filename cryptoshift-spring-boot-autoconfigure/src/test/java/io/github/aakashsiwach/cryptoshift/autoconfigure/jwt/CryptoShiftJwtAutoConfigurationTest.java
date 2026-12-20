package io.github.aakashsiwach.cryptoshift.autoconfigure.jwt;

import io.github.aakashsiwach.cryptoshift.autoconfigure.CryptoShiftAutoConfiguration;
import io.github.aakashsiwach.cryptoshift.autoconfigure.guard.StartupCryptoGuard;
import io.github.aakashsiwach.cryptoshift.core.policy.Severity;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwtValidationException;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CryptoShiftJwtAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(CryptoShiftAutoConfiguration.class,
                    CryptoShiftJwtAutoConfiguration.class));

    @Test
    void doesNothingUnlessEnabled() {
        runner.run(context -> {
            assertThat(context).doesNotHaveBean(JwtDecoder.class);
            assertThat(context).hasSingleBean(StartupCryptoGuard.class);
        });
    }

    @Test
    void issuesAndVerifiesMlDsaTokens() {
        runner.withPropertyValues("cryptoshift.jwt.enabled=true").run(context -> {
            Jwt issued = context.getBean(JwtEncoder.class).encode(JwtEncoderParameters.from(claims("aakash", 300)));

            Jwt decoded = context.getBean(JwtDecoder.class).decode(issued.getTokenValue());

            assertThat(decoded.getSubject()).isEqualTo("aakash");
            assertThat(decoded.getHeaders()).containsEntry("alg", "ML-DSA-65");
            assertThat(decoded.getExpiresAt()).isNotNull();
        });
    }

    @Test
    void honoursConfiguredParameterSet() {
        runner.withPropertyValues("cryptoshift.jwt.enabled=true", "cryptoshift.jwt.algorithm=ML-DSA-87").run(context -> {
            Jwt issued = context.getBean(JwtEncoder.class).encode(JwtEncoderParameters.from(claims("x", 300)));
            assertThat(issued.getHeaders()).containsEntry("alg", "ML-DSA-87");
        });
    }

    @Test
    void rejectsExpiredTokens() {
        runner.withPropertyValues("cryptoshift.jwt.enabled=true").run(context -> {
            Jwt issued = context.getBean(JwtEncoder.class).encode(JwtEncoderParameters.from(claims("x", -3600)));
            assertThatThrownBy(() -> context.getBean(JwtDecoder.class).decode(issued.getTokenValue()))
                    .isInstanceOf(JwtValidationException.class);
        });
    }

    @Test
    void rejectsAlgorithmsOutsideThePolicy() {
        runner.withPropertyValues("cryptoshift.jwt.enabled=true").run(context -> {
            String rs256 = b64("{\"alg\":\"RS256\"}") + "." + b64("{\"sub\":\"x\"}") + ".c2ln";
            String none = b64("{\"alg\":\"none\"}") + "." + b64("{\"sub\":\"x\"}") + ".";
            JwtDecoder decoder = context.getBean(JwtDecoder.class);
            assertThatThrownBy(() -> decoder.decode(rs256)).isInstanceOf(BadJwtException.class);
            assertThatThrownBy(() -> decoder.decode(none)).isInstanceOf(BadJwtException.class);
        });
    }

    @Test
    void routesLegacyAlgorithmsToLegacyDecoderUntilCutoff() {
        Jwt legacyJwt = Jwt.withTokenValue("legacy").header("alg", "RS256").subject("old-client").build();
        String rs256 = b64("{\\\"alg\\\":\\\"RS256\\\"}") + "." + b64("{\\\"sub\\\":\\\"old-client\\\"}") + ".c2ln";

        runner.withPropertyValues("cryptoshift.jwt.enabled=true", "cryptoshift.jwt.also-accept=RS256",
                        "cryptoshift.jwt.legacy-until=2999-12-31")
                .withBean(LegacyJwtDecoder.class, () -> token -> legacyJwt)
                .run(context -> assertThat(context.getBean(JwtDecoder.class).decode(rs256).getSubject())
                        .isEqualTo("old-client"));

        runner.withPropertyValues("cryptoshift.jwt.enabled=true", "cryptoshift.jwt.also-accept=RS256",
                        "cryptoshift.jwt.legacy-until=2020-01-01")
                .withBean(LegacyJwtDecoder.class, () -> token -> legacyJwt)
                .run(context -> assertThatThrownBy(() -> context.getBean(JwtDecoder.class).decode(rs256))
                        .isInstanceOf(BadJwtException.class)
                        .hasMessageContaining("no longer accepted"));
    }

    @Test
    void rejectsUnknownLegacyAlgorithmEvenWithCustomDecoder() {
        runner.withPropertyValues("cryptoshift.jwt.enabled=true", "cryptoshift.jwt.also-accept=NOT-A-JOSE-ALG")
                .withBean(LegacyJwtDecoder.class, () -> token -> {
                    throw new UnsupportedOperationException("not used");
                })
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void appliesConfiguredIssuerValidatorToCustomLegacyDecoder() {
        String rs256 = b64("{\\\"alg\\\":\\\"RS256\\\"}") + "." + b64("{\\\"sub\\\":\\\"old-client\\\"}") + ".c2ln";
        Jwt wrongIssuer = Jwt.withTokenValue(rs256).header("alg", "RS256")
                .issuer("https://wrong.example").subject("old-client").build();

        runner.withPropertyValues("cryptoshift.jwt.enabled=true", "cryptoshift.jwt.also-accept=RS256",
                        "cryptoshift.jwt.issuer=https://trusted.example",
                        "cryptoshift.jwt.legacy-until=2999-12-31")
                .withBean(LegacyJwtDecoder.class, () -> token -> wrongIssuer)
                .run(context -> assertThatThrownBy(() -> context.getBean(JwtDecoder.class).decode(rs256))
                        .isInstanceOf(JwtValidationException.class));
    }

    @Test
    void startupGuardFlagsLegacyAlgorithmsAndInMemoryKeys() {
        runner.withPropertyValues("cryptoshift.jwt.enabled=true", "cryptoshift.jwt.also-accept=RS256").run(context -> {
            StartupCryptoGuard guard = context.getBean(StartupCryptoGuard.class);
            assertThat(guard.findings()).anySatisfy(f -> {
                assertThat(f.asset()).isEqualTo("RS256");
                assertThat(f.severity()).isEqualTo(Severity.MEDIUM);
            });
            assertThat(guard.findings()).anySatisfy(f -> assertThat(f.asset()).isEqualTo("ml-dsa-keys"));
        });
    }

    @Test
    void failModeStopsStartupUnderStrictPolicy() {
        runner.withPropertyValues("cryptoshift.policy=pq-only", "cryptoshift.startup-check.mode=fail",
                        "cryptoshift.jwt.enabled=true", "cryptoshift.jwt.also-accept=RS256")
                .run(context -> assertThat(context).hasFailed());
    }

    private static JwtClaimsSet claims(String subject, long expiresInSeconds) {
        Instant now = Instant.now();
        return JwtClaimsSet.builder()
                .subject(subject)
                .issuedAt(expiresInSeconds > 0 ? now : now.minusSeconds(7200))
                .expiresAt(now.plusSeconds(expiresInSeconds))
                .build();
    }

    private static String b64(String json) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }
}
