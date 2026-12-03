package com.scamgraph.detection.dto;

import java.util.List;
import java.util.Map;

public record ScanResponse(
    String label,
    double confidence,
    int riskScore,
    String riskBand,
    List<String> explanations,
    IndicatorSet indicators,
    Map<String, Object> features   // URL features; null for message scans
) {
    public record IndicatorSet(
        List<String> urls,
        List<String> domains,
        List<String> phones,
        List<String> upiIds
    ) {}
}
