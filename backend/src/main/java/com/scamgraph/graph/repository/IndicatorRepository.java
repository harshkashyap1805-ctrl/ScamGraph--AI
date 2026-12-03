package com.scamgraph.graph.repository;

import com.scamgraph.graph.model.Indicator;
import com.scamgraph.graph.model.Indicator.IndicatorType;
import com.scamgraph.report.model.Report;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface IndicatorRepository extends JpaRepository<Indicator, Long> {

    Optional<Indicator> findByTypeAndValue(IndicatorType type, String value);

    boolean existsByTypeAndValue(IndicatorType type, String value);

    List<Indicator> findByValueIn(List<String> values);

    @Query("SELECT i FROM Indicator i ORDER BY i.reportCount DESC")
    List<Indicator> findTopByReportCount(org.springframework.data.domain.Pageable pageable);

    @Query("""
        SELECT i FROM Indicator i
        WHERE i.id IN (
            SELECT ind.id FROM Report r JOIN r.indicators ind WHERE r.id = :reportId
        )
        """)
    List<Indicator> findByReportId(Long reportId);
}
