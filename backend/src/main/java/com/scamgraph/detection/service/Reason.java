package com.scamgraph.detection.service;

/**
 * A single human-readable reason explaining part of a risk score.
 *
 * @param severity  how serious this individual signal is
 * @param code      machine-readable identifier (stable across releases)
 * @param text      plain-English sentence shown to the user
 * @param weight    contribution this reason made to the rule-based score (0–100)
 */
public record Reason(Severity severity, String code, String text, int weight) {

    public enum Severity {
        /** Borderline / informational — green */
        LOW,
        /** Notable but not conclusive — amber */
        MEDIUM,
        /** Strong scam signal — red */
        HIGH,
        /** Almost certain fraud — dark-red */
        CRITICAL
    }

    /** Convenience factory — weight defaults to 0 for display-only reasons. */
    public static Reason of(Severity severity, String code, String text) {
        return new Reason(severity, code, text, 0);
    }

    public static Reason of(Severity severity, String code, String text, int weight) {
        return new Reason(severity, code, text, weight);
    }
}
