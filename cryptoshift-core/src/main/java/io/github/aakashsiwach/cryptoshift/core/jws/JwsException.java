package io.github.aakashsiwach.cryptoshift.core.jws;

/** Thrown when a JWS cannot be created, parsed or verified. */
public class JwsException extends RuntimeException {

    public JwsException(String message) {
        super(message);
    }

    public JwsException(String message, Throwable cause) {
        super(message, cause);
    }
}
