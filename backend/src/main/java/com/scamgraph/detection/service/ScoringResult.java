package com.scamgraph.detection.service;

import java.util.List;

/**
 * Full scoring result — never handed to a caller without an explanation list.
 *
 * @param score       0–100 composite risk score
 * @param band        human-readable band label
 * @param reasons     ordered list of reasons (highest severity first)
 * @param mlScore     the raw 0–100 score from the ML model (60% weight)
 * @param ruleScore   the raw 0–100 score from rule signals (40% weight)
 */
public record ScoringResult(
    int score,
    RiskBand band,
    List<Reason> reasons,
    int mlScore,
    int ruleScore
) {
    public enum RiskBand {
        LOW("Low", 0, 24),
        MEDIUM("Medium", 25, 49),
        HIGH("High", 50, 74),
        CRITICAL("Critical", 75, 100);

        private final String label;
        private final int min;
        private final int max;

        RiskBand(String label, int min, int max) {
            this.label = label; this.min = min; this.max = max;
        }

        public String getLabel() { return label; }

        public static RiskBand of(int score) {
            for (RiskBand b : values()) {
                if (score >= b.min && score <= b.max) return b;
            }
            return CRITICAL;
        }
    }

    /** Convenience: returns true when the score is HIGH or CRITICAL. */
    public boolean isDangerous() {
        return band == RiskBand.HIGH || band == RiskBand.CRITICAL;
    }
}
