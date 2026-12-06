package io.github.aakashsiwach.cryptoshift.core.advisory;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Machine-readable database of algorithm status. The bundled copy lives at
 * {@value #DEFAULT_RESOURCE}; applications can point to a newer file without a code change.
 */
public final class AdvisoryRegistry {

    public static final String DEFAULT_RESOURCE = "cryptoshift/advisories.json";

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private final String version;
    private final String updated;
    private final List<AlgorithmAdvisory> algorithms;
    private final Map<String, AlgorithmAdvisory> byName = new HashMap<>();

    private AdvisoryRegistry(AdvisoryFile file) {
        this.version = file.version();
        this.updated = file.updated();
        this.algorithms = file.algorithms() == null ? List.of() : List.copyOf(file.algorithms());
        for (AlgorithmAdvisory advisory : algorithms) {
            byName.put(normalize(advisory.name()), advisory);
            for (String alias : advisory.aliases()) {
                byName.putIfAbsent(normalize(alias), advisory);
            }
        }
    }

    public static AdvisoryRegistry loadDefault() {
        try (InputStream in = AdvisoryRegistry.class.getClassLoader().getResourceAsStream(DEFAULT_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("Bundled advisory database not found: " + DEFAULT_RESOURCE);
            }
            return load(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static AdvisoryRegistry load(InputStream in) throws IOException {
        return new AdvisoryRegistry(MAPPER.readValue(in, AdvisoryFile.class));
    }

    public Optional<AlgorithmAdvisory> lookup(String name) {
        if (name == null || name.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(byName.get(normalize(name)));
    }

    public String version() {
        return version;
    }

    public String updated() {
        return updated;
    }

    public List<AlgorithmAdvisory> algorithms() {
        return algorithms;
    }

    static String normalize(String name) {
        return name.trim().toUpperCase(Locale.ROOT).replace('_', '-');
    }

    /** On-disk format of the advisory file. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public record AdvisoryFile(String version, String updated, List<AlgorithmAdvisory> algorithms) {
    }
}
