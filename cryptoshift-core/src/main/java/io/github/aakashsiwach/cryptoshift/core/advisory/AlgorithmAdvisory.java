package io.github.aakashsiwach.cryptoshift.core.advisory;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import io.github.aakashsiwach.cryptoshift.core.policy.AlgorithmCategory;
import io.github.aakashsiwach.cryptoshift.core.policy.AlgorithmStatus;

import java.util.List;

/**
 * One entry of the advisory database.
 *
 * @param name             canonical name, e.g. {@code ML-DSA-65}
 * @param aliases          other names it appears under, e.g. JOSE or JCA names
 * @param category         what it is used for
 * @param status           current standing
 * @param nistQuantumLevel NIST post-quantum security category (0 = none)
 * @param cnsa2            whether it is part of the NSA CNSA 2.0 suite
 * @param note             short context, e.g. a recent research result
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public record AlgorithmAdvisory(
        String name,
        List<String> aliases,
        AlgorithmCategory category,
        AlgorithmStatus status,
        int nistQuantumLevel,
        boolean cnsa2,
        String note) {

    public AlgorithmAdvisory {
        aliases = aliases == null ? List.of() : List.copyOf(aliases);
    }
}
