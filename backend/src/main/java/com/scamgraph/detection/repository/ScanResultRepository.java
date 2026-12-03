package com.scamgraph.detection.repository;

import com.scamgraph.detection.model.ScanResult;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;

@Repository
public interface ScanResultRepository extends JpaRepository<ScanResult, Long> {

    Page<ScanResult> findByScanTypeOrderByCreatedAtDesc(ScanResult.ScanType scanType, Pageable pageable);

    @Query("""
        SELECT s.riskBand, COUNT(s) FROM ScanResult s
        WHERE s.createdAt >= :since
        GROUP BY s.riskBand
        """)
    List<Object[]> countByRiskBandSince(LocalDateTime since);

    long countByScanType(ScanResult.ScanType scanType);
}
