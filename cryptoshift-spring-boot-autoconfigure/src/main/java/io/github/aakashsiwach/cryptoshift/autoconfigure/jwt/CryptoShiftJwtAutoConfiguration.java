package io.github.aakashsiwach.cryptoshift.autoconfigure.jwt;

import io.github.aakashsiwach.cryptoshift.autoconfigure.CryptoShiftAutoConfiguration;
import io.github.aakashsiwach.cryptoshift.autoconfigure.CryptoShiftProperties;
import io.github.aakashsiwach.cryptoshift.core.inventory.CryptoInventory;
import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaKeyRing;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.util.StringUtils;

import java.nio.file.Path;
import java.time.Clock;
import java.time.LocalDate;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * ML-DSA JWT support. Runs before Spring Boot's resource-server auto-configuration so its
 * {@link JwtDecoder} is the one Spring Security uses. Enable with {@code cryptoshift.jwt.enabled=true}.
 */
@AutoConfiguration(after = CryptoShiftAutoConfiguration.class,
        beforeName = "org.springframework.boot.autoconfigure.security.oauth2.resource.servlet.OAuth2ResourceServerAutoConfiguration")
@ConditionalOnClass(JwtDecoder.class)
@ConditionalOnProperty(prefix = "cryptoshift.jwt", name = "enabled", havingValue = "true")
public class CryptoShiftJwtAutoConfiguration {

    private static final String SPRING_JWT = "spring.security.oauth2.resourceserver.jwt.";

    @Bean
    @ConditionalOnMissingBean
    public MlDsaKeyRing cryptoShiftKeyRing(CryptoShiftProperties properties) {
        CryptoShiftProperties.Jwt jwt = properties.getJwt();
        Path store = StringUtils.hasText(jwt.getKeyStorePath()) ? Path.of(jwt.getKeyStorePath()) : null;
        return new MlDsaKeyRing(jwt.getAlgorithm(), jwt.getKeyRotation(), jwt.getKeyRetention(), store, Clock.systemUTC());
    }

    @Bean
    @ConditionalOnMissingBean(JwtEncoder.class)
    public CryptoShiftJwtEncoder cryptoShiftJwtEncoder(MlDsaKeyRing keyRing, CryptoInventory inventory) {
        return new CryptoShiftJwtEncoder(keyRing, inventory);
    }

    @Bean
    @ConditionalOnMissingBean(JwtDecoder.class)
    public CryptoShiftJwtDecoder cryptoShiftJwtDecoder(MlDsaKeyRing keyRing, CryptoShiftProperties properties,
                                                       CryptoInventory inventory,
                                                       ObjectProvider<LegacyJwtDecoder> legacyDecoders,
                                                       Environment environment) {
        CryptoShiftProperties.Jwt jwt = properties.getJwt();
        OAuth2TokenValidator<Jwt> validator = StringUtils.hasText(jwt.getIssuer())
                ? JwtValidators.createDefaultWithIssuer(jwt.getIssuer())
                : JwtValidators.createDefault();

        Set<String> legacyAlgorithms = new LinkedHashSet<>(jwt.getAlsoAccept());
        // Validate configuration even when a custom decoder is supplied; otherwise typos
        // would be accepted silently and fail only when real legacy tokens arrive.
        for (String name : legacyAlgorithms) {
            if (SignatureAlgorithm.from(name) == null) {
                throw new IllegalArgumentException("Unsupported cryptoshift.jwt.also-accept algorithm: " + name);
            }
        }
        JwtDecoder legacy = null;
        if (!legacyAlgorithms.isEmpty()) {
            LegacyJwtDecoder custom = legacyDecoders.getIfAvailable();
            String jwkSetUri = environment.getProperty(SPRING_JWT + "jwk-set-uri");
            if (custom != null) {
                legacy = custom::decode;
            } else if (StringUtils.hasText(jwkSetUri)) {
                NimbusJwtDecoder nimbus = NimbusJwtDecoder.withJwkSetUri(jwkSetUri)
                        .jwsAlgorithms(algorithms -> legacyAlgorithms.forEach(name -> {
                            SignatureAlgorithm algorithm = SignatureAlgorithm.from(name);
                            if (algorithm == null) {
                                throw new IllegalArgumentException(
                                        "Unsupported cryptoshift.jwt.also-accept algorithm: " + name);
                            }
                            algorithms.add(algorithm);
                        }))
                        .build();
                nimbus.setJwtValidator(validator);
                legacy = nimbus;
            }
        }

        LocalDate legacyUntil = StringUtils.hasText(jwt.getLegacyUntil()) ? LocalDate.parse(jwt.getLegacyUntil()) : null;
        return new CryptoShiftJwtDecoder(keyRing, legacy, legacyAlgorithms, legacyUntil, validator, inventory,
                Clock.systemUTC());
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(name = "org.springframework.web.servlet.DispatcherServlet")
    static class JwksEndpointConfiguration {

        @Bean
        @ConditionalOnMissingBean
        CryptoShiftJwksController cryptoShiftJwksController(MlDsaKeyRing keyRing) {
            return new CryptoShiftJwksController(keyRing);
        }
    }
}
