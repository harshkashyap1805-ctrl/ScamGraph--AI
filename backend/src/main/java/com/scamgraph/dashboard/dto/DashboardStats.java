package com.scamgraph.dashboard.dto;

import java.time.LocalDate;
import java.util.List;
import java.util.Map;

public record DashboardStats(
    long totalReports,
    long scamCount,
    long legitimateCount,
    long clusterCount,
    long messageScans,
    long urlScans,
    Map<String, Long> byRiskBand,
    List<TopDomain> topDomains,
    List<TrendPoint> trend
) {
    public record TopDomain(String domain, long count) {}
    public record TrendPoint(LocalDate date, long count) {}
}
