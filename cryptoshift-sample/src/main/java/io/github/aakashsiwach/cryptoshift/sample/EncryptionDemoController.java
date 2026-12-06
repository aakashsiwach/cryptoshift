package io.github.aakashsiwach.cryptoshift.sample;

import io.github.aakashsiwach.cryptoshift.core.encryption.CryptoAgileEncryptor;
import io.github.aakashsiwach.cryptoshift.core.encryption.EncryptionException;
import io.github.aakashsiwach.cryptoshift.core.encryption.EnvelopeInfo;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

/**
 * Post-quantum data encryption demo. Both endpoints require a bearer token.
 * In a real app you would call the encryptor from your service layer, not expose it over HTTP.
 */
@RestController
public class EncryptionDemoController {

    private final CryptoAgileEncryptor encryptor;

    public EncryptionDemoController(CryptoAgileEncryptor encryptor) {
        this.encryptor = encryptor;
    }

    /** Encrypt text bound to a context such as "customers.pan:42". */
    @PostMapping("/encrypt")
    public Map<String, Object> encrypt(@RequestParam String text, @RequestParam(defaultValue = "") String context) {
        String envelope = encryptor.encryptToString(text, context);
        EnvelopeInfo info = encryptor.inspect(envelope);
        return Map.of(
                "envelope", envelope,
                "suite", info.suite().displayName(),
                "kid", info.kid(),
                "bytes", info.size());
    }

    /** Decrypt; fails unless the context matches the one used to encrypt. */
    @PostMapping("/decrypt")
    public Map<String, Object> decrypt(@RequestParam String envelope, @RequestParam(defaultValue = "") String context) {
        return Map.of(
                "text", encryptor.decryptToString(envelope, context),
                "needsReEncryption", encryptor.needsReEncryption(envelope));
    }

    /** Same response for every failure, so callers learn nothing about why decryption failed. */
    @ExceptionHandler(EncryptionException.class)
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    public Map<String, Object> encryptionFailed() {
        return Map.of("error", "decryption_failed");
    }
}
