package com.scamgraph.graph.service;

import com.scamgraph.graph.dto.CytoEdge;
import com.scamgraph.graph.dto.CytoNode;
import com.scamgraph.graph.dto.GraphPayload;
import com.scamgraph.graph.dto.RelatedIndicatorsDto;
import com.scamgraph.graph.model.Indicator;
import com.scamgraph.graph.model.IndicatorEdge;
import com.scamgraph.graph.repository.IndicatorEdgeRepository;
import com.scamgraph.graph.repository.IndicatorRepository;
import com.scamgraph.report.model.Report;
import com.scamgraph.report.repository.ReportRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.stream.Collectors;

/**
 * Builds Cytoscape-compatible graph payloads from the indicator database.
 *
 * <h3>Graph model</h3>
 * <ul>
 *   <li><b>REPORT nodes</b> — one per submitted report</li>
 *   <li><b>INDICATOR nodes</b> — URL, DOMAIN, PHONE, UPI_ID, IP</li>
 *   <li><b>CONTAINS edges</b> — report → indicator (extracted from that report)</li>
 *   <li><b>SHARES edges</b>   — indicator ↔ indicator (co-occurred in same report)</li>
 * </ul>
 *
 * <p>All query methods are read-only transactions.</p>
 */
@Service
public class GraphService {

    private final ReportRepository      reportRepo;
    private final IndicatorRepository   indicatorRepo;
    private final IndicatorEdgeRepository edgeRepo;

    public GraphService(ReportRepository reportRepo,
                        IndicatorRepository indicatorRepo,
                        IndicatorEdgeRepository edgeRepo) {
        this.reportRepo    = reportRepo;
        this.indicatorRepo = indicatorRepo;
        this.edgeRepo      = edgeRepo;
    }

    // ── Full graph ────────────────────────────────────────────────────────────

    /**
     * Build the full graph with optional filters.
     *
     * @param clusterId  if non-null, restrict to reports in that cluster
     * @param minRisk    if non-null, only include reports with riskScore ≥ minRisk
     * @param type       if non-blank, only include indicators of that type (DOMAIN, PHONE, etc.)
     */
    @Transactional(readOnly = true)
    public GraphPayload buildGraph(Long clusterId, Integer minRisk, String type) {
        List<Report> reports = getFilteredReports(clusterId, minRisk);

        Set<Long> reportIds = reports.stream()
            .map(Report::getId).collect(Collectors.toSet());

        // Collect all indicator IDs referenced by the filtered reports
        Set<Long> indicatorIds = new HashSet<>();
        for (Report r : reports) r.getIndicators().forEach(i -> indicatorIds.add(i.getId()));

        List<Indicator> indicators = indicatorRepo.findAllById(indicatorIds);

        // Apply type filter
        if (type != null && !type.isBlank()) {
            String upperType = type.toUpperCase();
            indicators = indicators.stream()
                .filter(i -> i.getType().name().equals(upperType))
                .collect(Collectors.toList());
            // Recalculate indicatorIds after filter
            indicatorIds.retainAll(indicators.stream().map(Indicator::getId).collect(Collectors.toSet()));
        }

        // Build nodes
        List<CytoNode> nodes = new ArrayList<>();
        for (Report r : reports) {
            nodes.add(CytoNode.report(r.getId(), r.getTitle(), r.getRiskScore(),
                r.getRiskBand().name(),
                r.getCluster() != null ? r.getCluster().getId() : null));
        }
        for (Indicator i : indicators) {
            nodes.add(CytoNode.indicator(i.getId(), i.getType().name(), i.getValue(),
                i.getReportCount(),
                null)); // cluster assigned separately via ClusterService
        }

        // Build CONTAINS edges (report → indicator)
        List<CytoEdge> edges = new ArrayList<>();
        for (Report r : reports) {
            String reportNodeId = "report:" + r.getId();
            for (Indicator i : r.getIndicators()) {
                if (indicatorIds.contains(i.getId())) {
                    String indNodeId = i.getType().name().toLowerCase() + ":" + i.getValue();
                    edges.add(CytoEdge.contains(reportNodeId, indNodeId));
                }
            }
        }

        // Build SHARES edges (indicator ↔ indicator co-occurrence)
        List<Long> idList = new ArrayList<>(indicatorIds);
        List<IndicatorEdge> shareEdges = edgeRepo.findByIndicatorIds(idList);
        for (IndicatorEdge e : shareEdges) {
            if (indicatorIds.contains(e.getSource().getId())
                    && indicatorIds.contains(e.getTarget().getId())) {
                String srcId = e.getSource().getType().name().toLowerCase()
                               + ":" + e.getSource().getValue();
                String tgtId = e.getTarget().getType().name().toLowerCase()
                               + ":" + e.getTarget().getValue();
                edges.add(CytoEdge.shares(srcId, tgtId, e.getWeight()));
            }
        }

        return GraphPayload.of(dedupNodes(nodes), dedupEdges(edges));
    }

    // ── Related indicators ────────────────────────────────────────────────────

    /**
     * Return indicators related to a given indicator (share at least one edge).
     */
    @Transactional(readOnly = true)
    public RelatedIndicatorsDto relatedIndicators(Long indicatorId) {
        Indicator ind = indicatorRepo.findById(indicatorId)
            .orElseThrow(() -> new com.scamgraph.common.exception.ResourceNotFoundException(
                "Indicator not found: " + indicatorId));

        List<IndicatorEdge> edges =
            edgeRepo.findBySourceIdOrTargetId(indicatorId, indicatorId);

        List<RelatedIndicatorsDto.Related> related = edges.stream().map(e -> {
            Indicator other = e.getSource().getId().equals(indicatorId)
                ? e.getTarget() : e.getSource();
            return new RelatedIndicatorsDto.Related(
                other.getType().name().toLowerCase() + ":" + other.getValue(),
                other.getType().name(),
                other.getValue(),
                e.getWeight(),
                null
            );
        }).collect(Collectors.toList());

        return new RelatedIndicatorsDto(
            ind.getType().name().toLowerCase() + ":" + ind.getValue(),
            ind.getType().name(),
            ind.getValue(),
            ind.getReportCount(),
            related
        );
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private List<Report> getFilteredReports(Long clusterId, Integer minRisk) {
        List<Report> reports = reportRepo.findAll();
        if (clusterId != null) {
            reports = reports.stream()
                .filter(r -> r.getCluster() != null
                    && r.getCluster().getId().equals(clusterId))
                .collect(Collectors.toList());
        }
        if (minRisk != null) {
            reports = reports.stream()
                .filter(r -> r.getRiskScore() >= minRisk)
                .collect(Collectors.toList());
        }
        return reports;
    }

    private List<CytoNode> dedupNodes(List<CytoNode> nodes) {
        Map<String, CytoNode> seen = new LinkedHashMap<>();
        for (CytoNode n : nodes) seen.putIfAbsent(n.data().id(), n);
        return new ArrayList<>(seen.values());
    }

    private List<CytoEdge> dedupEdges(List<CytoEdge> edges) {
        Map<String, CytoEdge> seen = new LinkedHashMap<>();
        for (CytoEdge e : edges) seen.putIfAbsent(e.data().id(), e);
        return new ArrayList<>(seen.values());
    }
}
