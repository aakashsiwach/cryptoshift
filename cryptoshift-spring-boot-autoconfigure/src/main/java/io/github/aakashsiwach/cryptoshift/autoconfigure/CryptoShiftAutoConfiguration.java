package io.github.aakashsiwach.cryptoshift.autoconfigure;

import io.github.aakashsiwach.cryptoshift.autoconfigure.guard.StartupCryptoGuard;
import io.github.aakashsiwach.cryptoshift.core.advisory.AdvisoryRegistry;
import io.github.aakashsiwach.cryptoshift.core.inventory.CryptoInventory;
import io.github.aakashsiwach.cryptoshift.core.policy.PolicyEvaluator;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ResourceLoader;
import org.springframework.util.StringUtils;

import java.io.IOException;
import java.io.InputStream;

/**
 * Core beans: advisory database, policy evaluator, inventory and the startup guard.
 */
@AutoConfiguration
@EnableConfigurationProperties(CryptoShiftProperties.class)
public class CryptoShiftAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public AdvisoryRegistry cryptoShiftAdvisoryRegistry(CryptoShiftProperties properties, ResourceLoader resourceLoader)
            throws IOException {
        String location = properties.getAdvisories().getLocation();
        if (!StringUtils.hasText(location)) {
            return AdvisoryRegistry.loadDefault();
        }
        try (InputStream in = resourceLoader.getResource(location).getInputStream()) {
            return AdvisoryRegistry.load(in);
        }
    }

    @Bean
    @ConditionalOnMissingBean
    public PolicyEvaluator cryptoShiftPolicyEvaluator(AdvisoryRegistry registry, CryptoShiftProperties properties) {
        return new PolicyEvaluator(registry, properties.getPolicy());
    }

    @Bean
    @ConditionalOnMissingBean
    public CryptoInventory cryptoShiftInventory() {
        return new CryptoInventory();
    }

    @Bean
    @ConditionalOnMissingBean
    public StartupCryptoGuard cryptoShiftStartupGuard(Environment environment, ResourceLoader resourceLoader,
                                                      PolicyEvaluator evaluator, CryptoInventory inventory,
                                                      CryptoShiftProperties properties) {
        return new StartupCryptoGuard(environment, resourceLoader, evaluator, inventory, properties);
    }
}
