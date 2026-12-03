package com.scamgraph.graph.service;

import java.util.*;

/**
 * Path-compressed, union-by-rank Union-Find (Disjoint Set Union) over
 * arbitrary string IDs.
 *
 * <p>All operations run in amortised O(α(n)) ≈ O(1) time.</p>
 *
 * <p>This class is NOT thread-safe and is intended to be constructed and used
 * within a single request/transaction.</p>
 */
public class UnionFind {

    private final Map<String, String> parent = new HashMap<>();
    private final Map<String, Integer> rank  = new HashMap<>();

    /** Ensure the element exists in the structure. */
    public void add(String id) {
        parent.putIfAbsent(id, id);
        rank.putIfAbsent(id, 0);
    }

    /** Find the representative (root) of {@code id}'s component, with path compression. */
    public String find(String id) {
        parent.putIfAbsent(id, id);
        rank.putIfAbsent(id, 0);
        if (!parent.get(id).equals(id)) {
            parent.put(id, find(parent.get(id)));   // path compression
        }
        return parent.get(id);
    }

    /** Merge the components containing {@code a} and {@code b}. */
    public void union(String a, String b) {
        String ra = find(a), rb = find(b);
        if (ra.equals(rb)) return;
        // Union by rank
        int rankA = rank.getOrDefault(ra, 0);
        int rankB = rank.getOrDefault(rb, 0);
        if (rankA < rankB)      { parent.put(ra, rb); }
        else if (rankA > rankB) { parent.put(rb, ra); }
        else                    { parent.put(rb, ra); rank.merge(ra, 1, Integer::sum); }
    }

    /** Returns true if {@code a} and {@code b} are in the same component. */
    public boolean connected(String a, String b) {
        return find(a).equals(find(b));
    }

    /**
     * Return all connected components as a map: representative ID → member IDs.
     */
    public Map<String, Set<String>> components() {
        Map<String, Set<String>> groups = new LinkedHashMap<>();
        for (String id : parent.keySet()) {
            String root = find(id);
            groups.computeIfAbsent(root, k -> new LinkedHashSet<>()).add(id);
        }
        return groups;
    }

    /** Number of distinct components. */
    public int componentCount() {
        return (int) parent.keySet().stream().map(this::find).distinct().count();
    }

    public Set<String> allIds() { return Collections.unmodifiableSet(parent.keySet()); }
}
