package com.scamgraph.detection.service;

import com.scamgraph.detection.dto.ExtractedIndicators;
import com.scamgraph.detection.ml.UrlFeatureExtractor;
import com.scamgraph.detection.service.Reason.Severity;
import com.scamgraph.detection.service.RuleEngine.RuleSignal;
import com.scamgraph.detection.service.ScoringResult.RiskBand;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.stream.Collectors;

/**
 * Combines ML probability (60%) and rule-based signals (40%) into a
 * composite risk score 0–100 and a {@link RiskBand}.
 *
 * <h3>Formula</h3>
 * <pre>
 *   compositeScore = round(mlScore * 0.60 + ruleScore * 0.40)
 * </pre>
 *
 * <p>The result is <em>always</em> accompanied by a non-empty list of
 * {@link Reason}s — callers must never show a bare number.  When all
 * signals are absent (genuinely clean input) a single LOW-severity
 * "No suspicious indicators found" reason is added.</p>
 *
 * <p>Scores are clamped to [0, 100].</p>
 */
@Service
public class RiskScoringService {

    private static final double ML_WEIGHT   = 0.60;
    private static final double RULE_WEIGHT = 0.40;

    private final RuleEngine ruleEngine;

    public RiskScoringService(RuleEngine ruleEngine) {
        this.ruleEngine = ruleEngine;
    }

    // ── Public API ────────────────────────────────────────────────────────────

    /**
     * Score a text message (SMS / WhatsApp).
     *
     * @param mlProbabilityScam  raw probability [0.0–1.0] that the text is SCAM
     * @param text               original raw text (for rule evaluation)
     * @param indicators         indicators extracted from the text
     * @return complete {@link ScoringResult} — never null, reasons never empty
     */
    public ScoringResult scoreMessage(double mlProbabilityScam,
                                      String text,
                                      ExtractedIndicators indicators) {
        int mlScore = clamp((int) Math.round(mlProbabilityScam * 100));

        List<RuleSignal> textSignals = ruleEngine.evaluateText(text);
        List<RuleSignal> indSignals  = ruleEngine.evaluateIndicators(indicators);

        List<RuleSignal> allSignals = new ArrayList<>(textSignals);
        allSignals.addAll(indSignals);

        int ruleScore = ruleEngine.computeRuleScore(allSignals);
        int composite = composite(mlScore, ruleScore);

        return build(composite, mlScore, ruleScore, allSignals, null, null);
    }

    /**
     * Score a URL.
     *
     * @param mlProbabilityMalicious  raw probability [0.0–1.0] that the URL is MALICIOUS
     * @param features                15-element feature vector from {@link UrlFeatureExtractor}
     * @param url                     original URL string
     * @param indicators              indicators extracted from the URL
     * @return complete {@link ScoringResult} — never null, reasons never empty
     */
    public ScoringResult scoreUrl(double mlProbabilityMalicious,
                                  double[] features,
                                  String url,
                                  ExtractedIndicators indicators) {
        int mlScore = clamp((int) Math.round(mlProbabilityMalicious * 100));

        List<RuleSignal> urlSignals = ruleEngine.evaluateUrl(features, url);
        List<RuleSignal> indSignals = ruleEngine.evaluateIndicators(indicators);

        List<RuleSignal> allSignals = new ArrayList<>(urlSignals);
        allSignals.addAll(indSignals);

        int ruleScore = ruleEngine.computeRuleScore(allSignals);
        int composite = composite(mlScore, ruleScore);

        return build(composite, mlScore, ruleScore, allSignals, features, url);
    }

    // ── Shared builder ────────────────────────────────────────────────────────

    private ScoringResult build(int composite, int mlScore, int ruleScore,
                                List<RuleSignal> signals,
                                double[] features, String url) {
        List<Reason> reasons = ExplanationService.toReasons(signals);

        // Add URL-specific structural reasons when features are present
        if (features != null) {
            reasons = new ArrayList<>(reasons);
            reasons.addAll(ExplanationService.urlFeatureReasons(features));
        }

        // Guarantee a reason is always present
        if (reasons.isEmpty()) {
            reasons = List.of(Reason.of(Severity.LOW, "CLEAN",
                "No suspicious indicators detected in this content"));
        } else {
            // Sort: CRITICAL → HIGH → MEDIUM → LOW, then by weight desc
            reasons = reasons.stream()
                .sorted(Comparator
                    .comparingInt((Reason r) -> -r.severity().ordinal())
                    .thenComparingInt(r -> -r.weight()))
                .collect(Collectors.toList());
        }

        return new ScoringResult(composite, RiskBand.of(composite),
                                 Collections.unmodifiableList(reasons),
                                 mlScore, ruleScore);
    }

    // ── Maths ─────────────────────────────────────────────────────────────────

    int composite(int mlScore, int ruleScore) {
        return clamp((int) Math.round(mlScore * ML_WEIGHT + ruleScore * RULE_WEIGHT));
    }

    static int clamp(int v) {
        return Math.max(0, Math.min(100, v));
    }
}
