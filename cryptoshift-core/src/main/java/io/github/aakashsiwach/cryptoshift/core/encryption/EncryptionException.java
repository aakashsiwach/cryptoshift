package io.github.aakashsiwach.cryptoshift.core.encryption;

/**
 * Thrown when data cannot be encrypted or decrypted. Decryption failures deliberately carry
 * no detail about which check failed.
 */
public class EncryptionException extends RuntimeException {

    public EncryptionException(String message) {
        super(message);
    }

    public EncryptionException(String message, Throwable cause) {
        super(message, cause);
    }
}
