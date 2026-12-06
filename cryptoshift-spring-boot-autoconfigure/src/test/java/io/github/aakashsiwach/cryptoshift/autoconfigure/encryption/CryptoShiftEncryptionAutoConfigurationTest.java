package io.github.aakashsiwach.cryptoshift.autoconfigure.encryption;

import io.github.aakashsiwach.cryptoshift.autoconfigure.CryptoShiftAutoConfiguration;
import io.github.aakashsiwach.cryptoshift.autoconfigure.guard.StartupCryptoGuard;
import io.github.aakashsiwach.cryptoshift.core.encryption.CryptoAgileEncryptor;
import io.github.aakashsiwach.cryptoshift.core.encryption.EncryptionSuite;
import io.github.aakashsiwach.cryptoshift.core.inventory.CryptoInventory;
import io.github.aakashsiwach.cryptoshift.core.policy.Severity;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class CryptoShiftEncryptionAutoConfigurationTest {

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(CryptoShiftAutoConfiguration.class,
                    CryptoShiftEncryptionAutoConfiguration.class));

    @Test
    void doesNothingUnlessEnabled() {
        runner.run(context -> assertThat(context).doesNotHaveBean(CryptoAgileEncryptor.class));
    }

    @Test
    void encryptsAndRecordsInventory(@TempDir Path store) {
        runner.withPropertyValues("cryptoshift.encryption.enabled=true",
                        "cryptoshift.encryption.key-store-path=" + store)
                .run(context -> {
                    CryptoAgileEncryptor encryptor = context.getBean(CryptoAgileEncryptor.class);
                    String envelope = encryptor.encryptToString("4111-xxxx", "cards:7");

                    assertThat(encryptor.decryptToString(envelope, "cards:7")).isEqualTo("4111-xxxx");
                    assertThat(context.getBean(CryptoInventory.class).snapshot())
                            .anySatisfy(item -> assertThat(item.name()).isEqualTo("ML-KEM-768"));
                    assertThat(context.getBean(StartupCryptoGuard.class).findings())
                            .noneSatisfy(f -> assertThat(f.asset()).isEqualTo("ml-kem-keys"));
                });
    }

    @Test
    void honoursCnsa2Suite() {
        runner.withPropertyValues("cryptoshift.encryption.enabled=true", "cryptoshift.encryption.algorithm=ML-KEM-1024")
                .run(context -> {
                    CryptoAgileEncryptor encryptor = context.getBean(CryptoAgileEncryptor.class);
                    assertThat(encryptor.inspect(encryptor.encryptToString("x", null)).suite())
                            .isEqualTo(EncryptionSuite.MLKEM1024_HKDF_SHA384_A256GCM);
                });
    }

    @Test
    void warnsLoudlyAboutInMemoryKeys() {
        runner.withPropertyValues("cryptoshift.encryption.enabled=true").run(context ->
                assertThat(context.getBean(StartupCryptoGuard.class).findings()).anySatisfy(f -> {
                    assertThat(f.asset()).isEqualTo("ml-kem-keys");
                    assertThat(f.severity()).isEqualTo(Severity.HIGH);
                }));
    }

    @Test
    void rejectsUnknownAlgorithm() {
        runner.withPropertyValues("cryptoshift.encryption.enabled=true", "cryptoshift.encryption.algorithm=RSA-OAEP")
                .run(context -> assertThat(context).hasFailed());
    }
}
