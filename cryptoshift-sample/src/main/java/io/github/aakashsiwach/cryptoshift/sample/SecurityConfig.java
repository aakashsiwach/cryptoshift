package io.github.aakashsiwach.cryptoshift.sample;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.RSAKey;
import io.github.aakashsiwach.cryptoshift.autoconfigure.jwt.LegacyJwtDecoder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;

@Configuration
public class SecurityConfig {

    @Bean
    SecurityFilterChain api(HttpSecurity http) throws Exception {
        http.csrf(csrf -> csrf.disable())
                .authorizeHttpRequests(auth -> auth
                        // Demo only: token minting and actuator are open. Never do this in production.
                        .requestMatchers("/token", "/token/legacy", "/.well-known/**", "/actuator/**").permitAll()
                        .anyRequest().authenticated())
                .oauth2ResourceServer(oauth -> oauth.jwt(Customizer.withDefaults()));
        return http.build();
    }

    /**
     * Stands in for your existing identity provider, which still issues RS256 tokens.
     */
    @Bean
    RSAKey legacyRsaKey() throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        return new RSAKey.Builder((RSAPublicKey) pair.getPublic())
                .privateKey((RSAPrivateKey) pair.getPrivate())
                .keyID("legacy-rsa")
                .build();
    }

    /**
     * Keeps old RS256 tokens working during the migration window
     * (see cryptoshift.jwt.also-accept and legacy-until in application.yml).
     */
    @Bean
    LegacyJwtDecoder legacyJwtDecoder(RSAKey legacyRsaKey) throws JOSEException {
        return NimbusJwtDecoder.withPublicKey(legacyRsaKey.toRSAPublicKey()).build()::decode;
    }
}
