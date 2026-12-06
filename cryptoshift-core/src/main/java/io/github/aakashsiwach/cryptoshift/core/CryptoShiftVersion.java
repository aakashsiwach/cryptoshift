package io.github.aakashsiwach.cryptoshift.core;

/** Library version, read from the jar manifest when available. */
public final class CryptoShiftVersion {

    private static final String FALLBACK = "0.2.0-SNAPSHOT";

    private CryptoShiftVersion() {
    }

    public static String get() {
        String version = CryptoShiftVersion.class.getPackage().getImplementationVersion();
        return version != null ? version : FALLBACK;
    }
}
