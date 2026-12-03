package com.scamgraph.detection.service;

import com.scamgraph.detection.ml.UrlFeatureExtractor;
import com.scamgraph.detection.service.Reason.Severity;
import com.scamgraph.detection.service.RuleEngine.RuleSignal;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.stream.Collectors;

/**
 * Converts rule signals and URL feature vectors into ordered, plain-English
 * {@link Reason} lists.
 *
 * <h3>Contract</h3>
 * <ul>
 *   <li>Every reason has a {@link Severity}, a stable machine {@code code},
 *       and a plain-English {@code text}.</li>
 *   <li>Reasons are de-duplicated by code — the same signal never appears
 *       twice even if triggered by both rule engine and URL features.</li>
 *   <li>Output is sorted: CRITICAL → HIGH → MEDIUM → LOW.</li>
 *   <li>The returned list is <em>never empty</em>; callers receive at least
 *       one "CLEAN" reason when nothing is flagged.</li>
 * </ul>
 *
 * <p>This service is intentionally separate from {@link RiskScoringService}
 * so it can be called independently (e.g. for the Smart Explanation panel
 * without re-running the full scoring pipeline).</p>
 */
@Service
public class ExplanationService {

    // ── URL structural reasons (derived from feature vector, not rule signals) ─

    /**
     * Generate structural URL reasons from a 15-element feature vector.
     * These augment the rule-signal reasons rather than replacing them.
     */
    public static List<Reason> urlFeatureReasons(double[] f) {
        if (f == null || f.length < UrlFeatureExtractor.FEATURE_COUNT) return List.of();

        List<Reason> reasons = new ArrayList<>();

        if (f[0] > 75)
            reasons.add(Reason.of(Severity.LOW, "URL_TOO_LONG",
                "URL is unusually long (" + (int) f[0] + " chars) — may be obfuscating path", 8));

        if (f[2] > 4)
            reasons.add(Reason.of(Severity.LOW, "EXCESSIVE_DOTS",
                "URL contains " + (int) f[2] + " dots — excessive for a legitimate domain", 5));

        if (f[3] > 2)
            reasons.add(Reason.of(Severity.LOW, "MANY_HYPHENS",
                "Domain contains " + (int) f[3] + " hyphens — often seen in phishing domains", 7));

        if (f[4] > 0.3)
            reasons.add(Reason.of(Severity.LOW, "HIGH_DIGIT_RATIO",
                "URL contains " + Math.round(f[4] * 100) + "% digits — typical of random scam domains", 6));

        if (f[9] > 2)
            reasons.add(Reason.of(Severity.MEDIUM, "DEEP_SUBDOMAIN",
                "URL has " + (int) f[9] + " subdomain levels — used to fake legitimate-looking URLs", 10));

        if (f[13] > 5)
            reasons.add(Reason.of(Severity.LOW, "DEEP_PATH",
                "URL has " + (int) f[13] + " path segments — unusually deep path structure", 5));

        if (f[14] > 5)
            reasons.add(Reason.of(Severity.LOW, "SPECIAL_CHARS",
                "URL contains " + (int) f[14] + " special characters — may be an obfuscation attempt", 5));

        return reasons;
    }

    // ── Conversion from rule signals ──────────────────────────────────────────

    /**
     * Convert a list of {@link RuleSignal}s to {@link Reason}s,
     * de-duplicating by code.
     */
    public static List<Reason> toReasons(List<RuleSignal> signals) {
        if (signals == null || signals.isEmpty()) return new ArrayList<>();
        Map<String, Reason> byCode = new LinkedHashMap<>();
        for (RuleSignal s : signals) {
            byCode.putIfAbsent(s.name(),
                Reason.of(s.severity(), s.name(), s.explanationText(), s.weight()));
        }
        return new ArrayList<>(byCode.values());
    }

    // ── Full explanation builder (called externally) ───────────────────────────

    /**
     * Build a complete explanation from a {@link ScoringResult} — always non-empty.
     * Returns the already-sorted reasons list from the result, guaranteeing
     * the "CLEAN" fallback when nothing was flagged.
     */
    public List<Reason> explain(ScoringResult result) {
        List<Reason> reasons = new ArrayList<>(result.reasons());

        // De-duplicate by code (URL feature reasons may overlap rule reasons)
        Map<String, Reason> deduped = new LinkedHashMap<>();
        for (Reason r : reasons) deduped.putIfAbsent(r.code(), r);
        reasons = new ArrayList<>(deduped.values());

        // Sort: CRITICAL first, then HIGH, MEDIUM, LOW; ties broken by weight desc
        reasons.sort(Comparator
            .comparingInt((Reason r) -> -r.severity().ordinal())
            .thenComparingInt(r -> -r.weight()));

        // Guarantee non-empty
        if (reasons.isEmpty()) {
            reasons.add(Reason.of(Severity.LOW, "CLEAN",
                "No suspicious indicators found in this content"));
        }

        return Collections.unmodifiableList(reasons);
    }

    /**
     * Return just the plain-English text strings from a scored result,
     * in severity order. Convenience for JSON serialisation.
     */
    public List<String> explanationTexts(ScoringResult result) {
        return explain(result).stream()
            .map(Reason::text)
            .collect(Collectors.toList());
    }

    /**
     * Map a {@link ScoringResult.RiskBand} to an action recommendation.
     */
    public static String bandAdvice(ScoringResult.RiskBand band) {
        return switch (band) {
            case LOW      -> "This content appears safe. No action required.";
            case MEDIUM   -> "Some suspicious signals detected. Exercise caution before clicking or sharing.";
            case HIGH     -> "High risk detected. Do not click links or share any information.";
            case CRITICAL -> "Critical risk. This is very likely a scam or phishing attempt. Report immediately.";
        };
    }
}
