package com.scamgraph.report.dto;

import java.time.LocalDateTime;
import java.util.List;

public record ReportResponse(
    Long id,
    String title,
    String description,
    int riskScore,
    String riskBand,
    String label,
    Long clusterId,
    List<String> indicators,
    boolean duplicate,
    LocalDateTime createdAt
) {}
