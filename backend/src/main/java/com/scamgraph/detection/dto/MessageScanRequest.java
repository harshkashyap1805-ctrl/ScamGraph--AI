package com.scamgraph.detection.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record MessageScanRequest(
    @NotBlank @Size(max = 5000) String text
) {}
