package io.github.aakashsiwach.cryptoshift.core.policy;

/**
 * One evaluated use of cryptography.
 *
 * @param asset          algorithm or protocol name, e.g. {@code RS256}
 * @param location       where it was found, e.g. a property name
 * @param category       what the algorithm is used for
 * @param status         standing according to the advisory database
 * @param severity       severity under the active {@link CryptoPolicy}
 * @param message        human-readable explanation
 * @param recommendation what to move to, or {@code null} when nothing needs to change
 */
public record Finding(
        String asset,
        String location,
        AlgorithmCategory category,
        AlgorithmStatus status,
        Severity severity,
        String message,
        String recommendation) {

    /** Returns a copy with extra detail appended to the message. */
    public Finding withDetail(String detail) {
        if (detail == null || detail.isBlank()) {
            return this;
        }
        return new Finding(asset, location, category, status, severity, message + " " + detail, recommendation);
    }
}
