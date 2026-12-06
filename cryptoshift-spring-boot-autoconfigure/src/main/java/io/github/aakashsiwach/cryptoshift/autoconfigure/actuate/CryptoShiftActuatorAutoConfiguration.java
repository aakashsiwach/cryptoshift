package io.github.aakashsiwach.cryptoshift.autoconfigure.actuate;

import io.github.aakashsiwach.cryptoshift.autoconfigure.CryptoShiftAutoConfiguration;
import io.github.aakashsiwach.cryptoshift.autoconfigure.CryptoShiftProperties;
import io.github.aakashsiwach.cryptoshift.autoconfigure.encryption.CryptoShiftEncryptionAutoConfiguration;
import io.github.aakashsiwach.cryptoshift.autoconfigure.guard.StartupCryptoGuard;
import io.github.aakashsiwach.cryptoshift.autoconfigure.jwt.CryptoShiftJwtAutoConfiguration;
import io.github.aakashsiwach.cryptoshift.core.advisory.AdvisoryRegistry;
import io.github.aakashsiwach.cryptoshift.core.encryption.KemKeyRing;
import io.github.aakashsiwach.cryptoshift.core.inventory.CryptoInventory;
import io.github.aakashsiwach.cryptoshift.core.jws.MlDsaKeyRing;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.actuate.autoconfigure.endpoint.condition.ConditionalOnAvailableEndpoint;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;

/**
 * Registers the {@code crypto} actuator endpoint when Spring Boot Actuator is present.
 * Expose it with {@code management.endpoints.web.exposure.include=crypto}.
 */
@AutoConfiguration(after = {CryptoShiftAutoConfiguration.class, CryptoShiftJwtAutoConfiguration.class,
        CryptoShiftEncryptionAutoConfiguration.class})
@ConditionalOnClass({Endpoint.class, ConditionalOnAvailableEndpoint.class})
public class CryptoShiftActuatorAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnAvailableEndpoint
    public CryptoEndpoint cryptoShiftEndpoint(CryptoShiftProperties properties, AdvisoryRegistry registry,
                                              CryptoInventory inventory, StartupCryptoGuard guard,
                                              ObjectProvider<MlDsaKeyRing> keyRing,
                                              ObjectProvider<KemKeyRing> encryptionKeyRing) {
        return new CryptoEndpoint(properties, registry, inventory, guard, keyRing, encryptionKeyRing);
    }
}
