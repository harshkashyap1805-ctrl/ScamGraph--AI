package com.scamgraph.graph.dto;

import java.util.List;

/** Related indicators for GET /api/indicators/{id}/related */
public record RelatedIndicatorsDto(
    String       indicatorId,
    String       indicatorType,
    String       indicatorValue,
    int          reportCount,
    List<Related> related
) {
    public record Related(
        String indicatorId,
        String type,
        String value,
        int    sharedReports,
        Long   clusterId
    ) {}
}
