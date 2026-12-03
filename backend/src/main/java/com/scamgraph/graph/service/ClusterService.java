package com.scamgraph.graph.service;

import com.scamgraph.common.exception.ResourceNotFoundException;
import com.scamgraph.graph.dto.ClusterDto;
import com.scamgraph.graph.model.FraudCluster;
import com.scamgraph.graph.model.Indicator;
import com.scamgraph.graph.model.IndicatorEdge;
import com.scamgraph.graph.repository.FraudClusterRepository;
import com.scamgraph.graph.repository.IndicatorEdgeRepository;
import com.scamgraph.graph.repository.IndicatorRepository;
import com.scamgraph.report.model.Report;
import com.scamgraph.report.repository.ReportRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.stream.Collectors;

/**
 * Maintains Fraud Clusters — connected components of the indicator graph.
 *
 * <h3>Algorithm</h3>
 * Union-Find over indicator node IDs:
 * <ol>
 *   <li>Add every indicator as a singleton.</li>
 *   <li>For every {@link IndicatorEdge}, union its two endpoints.</li>
 *   <li>Each resulting component is one {@link FraudCluster}.</li>
 * </ol>
 *
 * <h3>Incremental update</h3>
 * When a new report is saved, {@link #recomputeAsync()} is called on a
 * background thread so the HTTP response is not delayed.  The full
 * recompute is cheap (O(E·α(N))) for typical fraud graph sizes.
 *
 * <h3>Cluster risk</h3>
 * <ul>
 *   <li>maxRiskScore — worst report in the cluster</li>
 *   <li>avgRiskScore — mean of all report scores</li>
 *   <li>dominantRiskBand — band of the max score</li>
 *   <li>indicatorDiversity — number of distinct indicator types</li>
 * </ul>
 */
@Service
public class ClusterService {

    private static final Logger log = LoggerFactory.getLogger(ClusterService.class);

    private final IndicatorRepository     indicatorRepo;
    private final IndicatorEdgeRepository edgeRepo;
    private final FraudClusterRepository  clusterRepo;
    private final ReportRepository        reportRepo;

    public ClusterService(IndicatorRepository indicatorRepo,
                          IndicatorEdgeRepository edgeRepo,
                          FraudClusterRepository clusterRepo,
                          ReportRepository reportRepo) {
        this.indicatorRepo = indicatorRepo;
        this.edgeRepo      = edgeRepo;
        this.clusterRepo   = clusterRepo;
        this.reportRepo    = reportRepo;
    }

    // ── Public API ────────────────────────────────────────────────────────────

    /**
     * Trigger a full cluster recompute on a background thread.
     * Called after each new report is committed.
     */
    @Async
    public void recomputeAsync() {
        try {
            recompute();
        } catch (Exception e) {
            log.error("Background cluster recompute failed: {}", e.getMessage(), e);
        }
    }

    /**
     * Full synchronous recompute — may be called on startup for demo data.
     */
    @Transactional
    public void recompute() {
        log.info("ClusterService: starting cluster recompute …");

        List<Indicator>     indicators = indicatorRepo.findAll();
        List<IndicatorEdge> edges      = edgeRepo.findAll();

        if (indicators.isEmpty()) {
            log.info("ClusterService: no indicators — skipping");
            return;
        }

        // ── Step 1: build Union-Find ──────────────────────────────────────────
        UnionFind uf = new UnionFind();
        Map<Long, Indicator> byId = new HashMap<>();
        for (Indicator ind : indicators) {
            String nodeId = nodeId(ind);
            uf.add(nodeId);
            byId.put(ind.getId(), ind);
        }
        for (IndicatorEdge e : edges) {
            uf.union(nodeId(e.getSource()), nodeId(e.getTarget()));
        }

        // ── Step 2: map component root → member indicator IDs ─────────────────
        Map<String, Set<String>> components = uf.components();

        // ── Step 3: delete existing clusters (full recompute) ─────────────────
        // Detach reports from clusters first to avoid FK violation
        List<Report> allReports = reportRepo.findAll();
        for (Report r : allReports) r.setCluster(null);
        reportRepo.saveAll(allReports);
        clusterRepo.deleteAll();
        clusterRepo.flush();

        // ── Step 4: persist new clusters ─────────────────────────────────────
        // Collect per-component metadata
        List<Report> reportsFull = reportRepo.findAll();
        // Build indicator-id → reports index
        Map<Long, List<Report>> indToReports = new HashMap<>();
        for (Report r : reportsFull) {
            for (Indicator ind : r.getIndicators()) {
                indToReports.computeIfAbsent(ind.getId(), k -> new ArrayList<>()).add(r);
            }
        }

        int clusterSeq = 1;
        for (Map.Entry<String, Set<String>> entry : components.entrySet()) {
            Set<String> memberNodeIds = entry.getValue();

            // Collect all indicator IDs in this component
            Set<Long> memberIndIds = memberNodeIds.stream()
                .map(this::idFromNodeId).filter(Objects::nonNull)
                .collect(Collectors.toSet());

            // Collect all reports in this component
            Set<Long> memberReportIds = new HashSet<>();
            for (Long indId : memberIndIds) {
                List<Report> reps = indToReports.getOrDefault(indId, List.of());
                reps.forEach(r -> memberReportIds.add(r.getId()));
            }

            // Risk stats
            List<Report> clusterReports = reportsFull.stream()
                .filter(r -> memberReportIds.contains(r.getId()))
                .collect(Collectors.toList());

            int maxRisk  = clusterReports.stream().mapToInt(Report::getRiskScore).max().orElse(0);
            double avgRisk = clusterReports.stream().mapToInt(Report::getRiskScore).average().orElse(0.0);

            // Top indicator = highest report_count
            String topIndicator = memberIndIds.stream()
                .map(byId::get).filter(Objects::nonNull)
                .max(Comparator.comparingInt(Indicator::getReportCount))
                .map(Indicator::getValue).orElse("unknown");

            // Indicator diversity
            long diversity = memberIndIds.stream()
                .map(byId::get).filter(Objects::nonNull)
                .map(Indicator::getType).distinct().count();

            String clusterName = "Cluster-" + clusterSeq++;

            FraudCluster cluster = FraudCluster.builder()
                .name(clusterName)
                .reportCount(memberReportIds.size())
                .nodeCount(memberIndIds.size())
                .topIndicator(topIndicator)
                .build();
            cluster = clusterRepo.save(cluster);

            // Assign cluster to member reports
            final FraudCluster savedCluster = cluster;
            for (Report r : clusterReports) {
                r.setCluster(savedCluster);
            }
            reportRepo.saveAll(clusterReports);
        }

        log.info("ClusterService: recompute complete. {} clusters created",
            components.size());
    }

    // ── Query ─────────────────────────────────────────────────────────────────

    @Transactional(readOnly = true)
    public List<ClusterDto> getAllClusters() {
        return clusterRepo.findAllOrderByReportCountDesc()
            .stream()
            .map(c -> toDto(c, enrichmentFor(c)))
            .collect(Collectors.toList());
    }

    @Transactional(readOnly = true)
    public ClusterDto getCluster(Long id) {
        FraudCluster cluster = clusterRepo.findById(id)
            .orElseThrow(() -> new ResourceNotFoundException("Cluster not found: " + id));
        return toDto(cluster, enrichmentFor(cluster));
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    private static String nodeId(Indicator ind) {
        return ind.getType().name() + ":" + ind.getId();
    }

    /** Extract the numeric indicator ID from a nodeId string "TYPE:id". */
    private Long idFromNodeId(String nodeId) {
        int colon = nodeId.indexOf(':');
        if (colon < 0) return null;
        try { return Long.parseLong(nodeId.substring(colon + 1)); }
        catch (NumberFormatException e) { return null; }
    }

    private record ClusterEnrichment(int maxRisk, double avgRisk,
                                     String band, int diversity,
                                     List<String> types) {}

    private ClusterEnrichment enrichmentFor(FraudCluster cluster) {
        List<Report> clusterReports = reportRepo.findAll().stream()
            .filter(r -> r.getCluster() != null
                && r.getCluster().getId().equals(cluster.getId()))
            .collect(Collectors.toList());

        int    maxRisk  = clusterReports.stream().mapToInt(Report::getRiskScore).max().orElse(0);
        double avgRisk  = clusterReports.stream().mapToInt(Report::getRiskScore).average().orElse(0.0);

        // Collect indicator types in this cluster
        Set<String> typeSet = new LinkedHashSet<>();
        for (Report r : clusterReports)
            r.getIndicators().forEach(i -> typeSet.add(i.getType().name()));

        String band = maxRisk >= 75 ? "CRITICAL"
                    : maxRisk >= 50 ? "HIGH"
                    : maxRisk >= 25 ? "MEDIUM" : "LOW";

        return new ClusterEnrichment(maxRisk, avgRisk, band,
            typeSet.size(), new ArrayList<>(typeSet));
    }

    private ClusterDto toDto(FraudCluster c, ClusterEnrichment e) {
        return new ClusterDto(
            c.getId(), c.getName(), c.getReportCount(), c.getNodeCount(),
            c.getTopIndicator(), e.maxRisk(), e.avgRisk(), e.band(),
            e.diversity(), e.types(),
            c.getComputedAt()
        );
    }
}
