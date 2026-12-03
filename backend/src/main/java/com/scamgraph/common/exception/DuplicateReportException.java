package com.scamgraph.common.exception;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.ResponseStatus;

@ResponseStatus(HttpStatus.CONFLICT)
public class DuplicateReportException extends RuntimeException {
    private final Long existingReportId;

    public DuplicateReportException(Long existingReportId) {
        super("Duplicate report detected. Existing report id: " + existingReportId);
        this.existingReportId = existingReportId;
    }

    public Long getExistingReportId() { return existingReportId; }
}
