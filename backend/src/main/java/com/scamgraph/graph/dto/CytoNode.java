package com.scamgraph.graph.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

/**
 * A single Cytoscape.js-compatible node element.
 *
 * <pre>
 * {
 *   "data": {
 *     "id":          "domain:sbi-login.tk",
 *     "label":       "sbi-login.tk",
 *     "type":        "DOMAIN",
 *     "nodeKind":    "INDICATOR",
 *     "riskScore":   87,
 *     "riskBand":    "HIGH",
 *     "reportCount": 5,
 *     "clusterId":   3
 *   }
 * }
 * </pre>
 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record CytoNode(Data data) {

    @JsonInclude(JsonInclude.Include.NON_NULL)
    public record Data(
        String  id,
        String  label,
        /** REPORT | URL | DOMAIN | PHONE | UPI_ID | IP */
        String  type,
        /** REPORT or INDICATOR */
        String  nodeKind,
        Integer riskScore,
        String  riskBand,
        Integer reportCount,
        Long    clusterId
    ) {}

    // ── Factories ─────────────────────────────────────────────────────────────

    public static CytoNode report(Long reportId, String title,
                                   int riskScore, String riskBand, Long clusterId) {
        return new CytoNode(new Data(
            "report:" + reportId, truncate(title, 60),
            "REPORT", "REPORT",
            riskScore, riskBand, null, clusterId));
    }

    public static CytoNode indicator(Long indicatorId, String type, String value,
                                      int reportCount, Long clusterId) {
        return new CytoNode(new Data(
            indicatorType(type) + ":" + value,
            truncate(value, 50),
            type, "INDICATOR",
            null, null, reportCount, clusterId));
    }

    private static String indicatorType(String type) {
        return type == null ? "indicator" : type.toLowerCase();
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() > max ? s.substring(0, max) + "…" : s;
    }
}
