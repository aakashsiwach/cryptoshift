package io.github.aakashsiwach.cryptoshift.core.jws;

import java.util.Base64;

/** Unpadded base64url, as used by JOSE. */
public final class Base64Url {

    private static final Base64.Encoder ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder DECODER = Base64.getUrlDecoder();

    private Base64Url() {
    }

    public static String encode(byte[] bytes) {
        return ENCODER.encodeToString(bytes);
    }

    public static byte[] decode(String value) {
        try {
            return DECODER.decode(value);
        } catch (IllegalArgumentException e) {
            throw new JwsException("Invalid base64url data", e);
        }
    }
}
