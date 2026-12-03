package com.scamgraph.graph.dto;

import java.time.LocalDateTime;
import java.util.List;

/**
 * Cluster summary returned by GET /api/clusters and GET /api/clusters/{id}.
 */
public record ClusterDto(
    Long   id,
    String name,
    int    reportCount,
    int    nodeCount,
    String topIndicator,
    int    maxRiskScore,
    double avgRiskScore,
    String dominantRiskBand,
    int    indicatorDiversity,   // number of distinct indicator types in cluster
    List<String> indicatorTypes, // e.g. ["DOMAIN","PHONE","UPI_ID"]
    LocalDateTime computedAt
) {}
