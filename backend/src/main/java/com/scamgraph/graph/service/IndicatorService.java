package com.scamgraph.graph.service;

import com.scamgraph.detection.dto.ExtractedIndicators;
import com.scamgraph.graph.model.Indicator;
import com.scamgraph.graph.model.Indicator.IndicatorType;
import com.scamgraph.graph.model.IndicatorEdge;
import com.scamgraph.graph.repository.IndicatorEdgeRepository;
import com.scamgraph.graph.repository.IndicatorRepository;
import com.scamgraph.report.model.Report;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.*;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Maintains the indicator graph as reports arrive.
 *
 * <h3>Contract</h3>
 * <ol>
 *   <li>For each extracted indicator, upsert an {@link Indicator} row
 *       (insert if new, increment report_count if existing).</li>
 *   <li>Link each upserted {@link Indicator} to the {@link Report} via the
 *       {@code report_indicators} join table.</li>
 *   <li>For every pair of indicators in the same report, upsert an
 *       {@link IndicatorEdge} (insert weight=1 if new, increment if existing).</li>
 * </ol>
 */
@Service
public class IndicatorService {

    private static final Logger log = LoggerFactory.getLogger(IndicatorService.class);

    private final IndicatorRepository     indicatorRepo;
    private final IndicatorEdgeRepository edgeRepo;

    public IndicatorService(IndicatorRepository indicatorRepo,
                            IndicatorEdgeRepository edgeRepo) {
        this.indicatorRepo = indicatorRepo;
        this.edgeRepo      = edgeRepo;
    }

    // ── Public API ────────────────────────────────────────────────────────────

    /**
     * Process all indicators extracted from a report:
     * upsert each indicator, link it to the report, and upsert co-occurrence edges.
     *
     * @return the set of upserted/updated {@link Indicator}s linked to the report
     */
    @Transactional
    public Set<Indicator> processReportIndicators(Report report,
                                                   ExtractedIndicators extracted) {
        List<Indicator> upserted = new ArrayList<>();

        // Upsert each extracted value
        for (String url   : extracted.urls())    upserted.add(upsert(IndicatorType.URL,    url));
        for (String domain: extracted.domains()) upserted.add(upsert(IndicatorType.DOMAIN, domain));
        for (String phone : extracted.phones())  upserted.add(upsert(IndicatorType.PHONE,  phone));
        for (String upi   : extracted.upiIds())  upserted.add(upsert(IndicatorType.UPI_ID, upi));
        for (String ip    : extracted.ips())     upserted.add(upsert(IndicatorType.IP,     ip));

        if (upserted.isEmpty()) return Set.of();

        // Link to report (JPA managed collection)
        report.getIndicators().addAll(upserted);

        // Upsert co-occurrence edges for every distinct pair
        upsertEdges(upserted);

        log.debug("Report {} linked to {} indicators", report.getId(), upserted.size());
        return new HashSet<>(upserted);
    }

    /**
     * Upsert a single indicator (find-or-create + increment report_count).
     */
    @Transactional
    public Indicator upsert(IndicatorType type, String value) {
        String normalised = normalise(type, value);
        return indicatorRepo.findByTypeAndValue(type, normalised)
            .map(existing -> {
                existing.setReportCount(existing.getReportCount() + 1);
                return indicatorRepo.save(existing);
            })
            .orElseGet(() -> {
                Indicator newInd = Indicator.builder()
                    .type(type).value(normalised).reportCount(1).build();
                return indicatorRepo.save(newInd);
            });
    }

    // ── Edge upsert ───────────────────────────────────────────────────────────

    private void upsertEdges(List<Indicator> indicators) {
        // All pairs (i < j) to avoid duplicate edges
        for (int i = 0; i < indicators.size(); i++) {
            for (int j = i + 1; j < indicators.size(); j++) {
                Indicator a = indicators.get(i);
                Indicator b = indicators.get(j);
                // Canonical order: smaller id first
                long srcId = Math.min(a.getId(), b.getId());
                long tgtId = Math.max(a.getId(), b.getId());
                upsertEdge(srcId, tgtId);
            }
        }
    }

    private void upsertEdge(long srcId, long tgtId) {
        edgeRepo.findBySourceIdAndTargetId(srcId, tgtId)
            .ifPresentOrElse(
                edge -> {
                    edge.setWeight(edge.getWeight() + 1);
                    edgeRepo.save(edge);
                },
                () -> {
                    Indicator src = indicatorRepo.getReferenceById(srcId);
                    Indicator tgt = indicatorRepo.getReferenceById(tgtId);
                    edgeRepo.save(IndicatorEdge.builder()
                        .source(src).target(tgt).weight(1).build());
                }
            );
    }

    // ── Normalisation ─────────────────────────────────────────────────────────

    private String normalise(IndicatorType type, String value) {
        if (value == null) return "";
        return switch (type) {
            case DOMAIN -> value.trim().toLowerCase();
            case URL    -> value.trim().toLowerCase();
            case PHONE  -> value.trim();   // already E.164
            case UPI_ID -> value.trim().toLowerCase();
            case IP     -> value.trim();
        };
    }

    // ── Convenience query ─────────────────────────────────────────────────────

    /**
     * Return all indicators linked to a given report (read-only).
     */
    @Transactional(readOnly = true)
    public List<Indicator> getByReportId(Long reportId) {
        return indicatorRepo.findByReportId(reportId);
    }

    /**
     * Find indicator by type + value (normalised lookup).
     */
    @Transactional(readOnly = true)
    public Optional<Indicator> find(IndicatorType type, String value) {
        return indicatorRepo.findByTypeAndValue(type, normalise(type, value));
    }
}
