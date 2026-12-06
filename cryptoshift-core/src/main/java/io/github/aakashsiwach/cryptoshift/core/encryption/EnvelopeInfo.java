package io.github.aakashsiwach.cryptoshift.core.encryption;

/**
 * What an envelope says about itself, readable without the private key.
 *
 * @param formatVersion envelope format version
 * @param suite         encryption suite used
 * @param kid           ID of the key that can decrypt it
 * @param size          total envelope size in bytes
 */
public record EnvelopeInfo(int formatVersion, EncryptionSuite suite, String kid, int size) {
}
