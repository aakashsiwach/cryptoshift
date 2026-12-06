package io.github.aakashsiwach.cryptoshift.core.inventory;

import io.github.aakashsiwach.cryptoshift.core.policy.AlgorithmCategory;

import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe record of the cryptography an application has configured or actually used.
 * Locations should come from a small fixed set (property names, component names), not
 * from request data.
 */
public final class CryptoInventory {

    private final ConcurrentMap<String, Entry> entries = new ConcurrentHashMap<>();

    public void record(String name, AlgorithmCategory category, String location) {
        if (name == null || name.isBlank()) {
            return;
        }
        entries.computeIfAbsent(name.toUpperCase(Locale.ROOT), key -> new Entry(name, category)).touch(location);
    }

    public List<InventoryItem> snapshot() {
        return entries.values().stream()
                .map(Entry::toItem)
                .sorted(Comparator.comparing(InventoryItem::name))
                .toList();
    }

    /**
     * @param name      algorithm or protocol name
     * @param category  what it is used for
     * @param locations where it was seen
     * @param uses      how many times it was recorded
     */
    public record InventoryItem(String name, AlgorithmCategory category, Set<String> locations, long uses) {
    }

    private static final class Entry {
        private final String name;
        private final AlgorithmCategory category;
        private final Set<String> locations = ConcurrentHashMap.newKeySet();
        private final AtomicLong uses = new AtomicLong();

        Entry(String name, AlgorithmCategory category) {
            this.name = name;
            this.category = category == null ? AlgorithmCategory.UNKNOWN : category;
        }

        void touch(String location) {
            if (location != null) {
                locations.add(location);
            }
            uses.incrementAndGet();
        }

        InventoryItem toItem() {
            return new InventoryItem(name, category, Collections.unmodifiableSet(new TreeSet<>(locations)), uses.get());
        }
    }
}
