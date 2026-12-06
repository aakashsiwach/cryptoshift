package io.github.aakashsiwach.cryptoshift.core.jws;

import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.security.Provider;

/**
 * Holds a private BouncyCastle provider instance. It is used directly rather than
 * registered globally, so adding cryptoshift does not change the JVM's provider order.
 */
public final class Providers {

    private static final Provider BOUNCY_CASTLE = new BouncyCastleProvider();

    private Providers() {
    }

    public static Provider bouncyCastle() {
        return BOUNCY_CASTLE;
    }
}
