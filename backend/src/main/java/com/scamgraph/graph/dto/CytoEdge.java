package com.scamgraph.graph.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * A single Cytoscape.js-compatible edge element.
 *
 * <pre>
 * {
 *   "data": {
 *     "id":     "edge:report:42-domain:sbi-login.tk",
 *     "source": "report:42",
 *     "target": "domain:sbi-login.tk",
 *     "label":  "CONTAINS",
 *     "weight": 1
 *   }
 * }
 * </pre>
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CytoEdge(Data data) {

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Data(
        String  id,
        String  source,
        String  target,
        /** CONTAINS (report→indicator) | SHARES (indicator co-occurrence) */
        String  label,
        int     weight
    ) {}

    // ── Factories ─────────────────────────────────────────────────────────────

    /** Report → Indicator edge (report contains this indicator). */
    public static CytoEdge contains(String reportNodeId, String indicatorNodeId) {
        return new CytoEdge(new Data(
            "edge:" + reportNodeId + "-" + indicatorNodeId,
            reportNodeId, indicatorNodeId,
            "CONTAINS", 1));
    }

    /** Indicator ↔ Indicator edge (co-occurrence within same report). */
    public static CytoEdge shares(String srcNodeId, String tgtNodeId, int weight) {
        // Canonical order so edge id is deterministic regardless of direction
        String a = srcNodeId.compareTo(tgtNodeId) <= 0 ? srcNodeId : tgtNodeId;
        String b = srcNodeId.compareTo(tgtNodeId) <= 0 ? tgtNodeId : srcNodeId;
        return new CytoEdge(new Data(
            "edge:" + a + "-" + b,
            a, b,
            "SHARES", weight));
    }
}
