package com.scamgraph.graph.dto;

import java.util.List;

/**
 * Full graph payload returned by GET /api/graph.
 * Both lists contain Cytoscape.js-compatible element wrappers.
 */
public record GraphPayload(
    List<CytoNode> nodes,
    List<CytoEdge> edges,
    int totalNodes,
    int totalEdges
) {
    public static GraphPayload of(List<CytoNode> nodes, List<CytoEdge> edges) {
        return new GraphPayload(nodes, edges, nodes.size(), edges.size());
    }
}
