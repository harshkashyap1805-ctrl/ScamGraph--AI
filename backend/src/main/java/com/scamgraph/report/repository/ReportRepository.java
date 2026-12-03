package com.scamgraph.report.repository;

import com.scamgraph.report.model.Report;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface ReportRepository extends JpaRepository<Report, Long> {

    Optional<Report> findByContentHash(String contentHash);

    boolean existsByContentHash(String contentHash);

    Page<Report> findAllByOrderByCreatedAtDesc(Pageable pageable);

    /** Reports that share any indicator with the given indicator ids */
    @Query("""
        SELECT DISTINCT r FROM Report r
        JOIN r.indicators i
        WHERE i.id IN :indicatorIds
        """)
    List<Report> findByIndicatorIds(List<Long> indicatorIds);

    @Query("SELECT COUNT(r) FROM Report r WHERE r.label = 'SCAM'")
    long countScam();

    @Query("""
        SELECT r.riskBand, COUNT(r) FROM Report r
        GROUP BY r.riskBand
        """)
    List<Object[]> countByRiskBand();
}
