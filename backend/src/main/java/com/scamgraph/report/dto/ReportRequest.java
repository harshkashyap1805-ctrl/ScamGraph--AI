package com.scamgraph.report.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ReportRequest(
    @NotBlank @Size(max = 500) String title,
    @Size(max = 2000) String description,
    @NotBlank @Size(max = 5000) String rawText,
    @Size(max = 30) String reporterContact   // optional phone; masked before storage
) {}
