package io.github.aakashsiwach.cryptoshift.autoconfigure.encryption;

import io.github.aakashsiwach.cryptoshift.autoconfigure.CryptoShiftAutoConfiguration;
import io.github.aakashsiwach.cryptoshift.autoconfigure.CryptoShiftProperties;
import io.github.aakashsiwach.cryptoshift.core.encryption.CryptoAgileEncryptor;
import io.github.aakashsiwach.cryptoshift.core.encryption.EncryptionSuite;
import io.github.aakashsiwach.cryptoshift.core.encryption.KemKeyRing;
import io.github.aakashsiwach.cryptoshift.core.inventory.CryptoInventory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.util.StringUtils;

import java.nio.file.Path;
import java.time.Clock;

/**
 * Post-quantum, re-encryptable data encryption. Enable with {@code cryptoshift.encryption.enabled=true}.
 */
@AutoConfiguration(after = CryptoShiftAutoConfiguration.class)
@ConditionalOnProperty(prefix = "cryptoshift.encryption", name = "enabled", havingValue = "true")
public class CryptoShiftEncryptionAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    public KemKeyRing cryptoShiftEncryptionKeyRing(CryptoShiftProperties properties) {
        CryptoShiftProperties.Encryption encryption = properties.getEncryption();
        EncryptionSuite suite = EncryptionSuite.fromName(encryption.getAlgorithm())
                .orElseThrow(() -> new IllegalArgumentException("cryptoshift.encryption.algorithm must be ML-KEM-768 or ML-KEM-1024, was '"
                        + encryption.getAlgorithm() + "'"));
        Path store = StringUtils.hasText(encryption.getKeyStorePath()) ? Path.of(encryption.getKeyStorePath()) : null;
        return new KemKeyRing(suite, encryption.getKeyRotation(), store, Clock.systemUTC());
    }

    @Bean
    @ConditionalOnMissingBean
    public CryptoAgileEncryptor cryptoShiftEncryptor(KemKeyRing keyRing, CryptoInventory inventory) {
        return new CryptoAgileEncryptor(keyRing, inventory);
    }
}
