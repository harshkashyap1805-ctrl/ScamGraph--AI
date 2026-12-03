package com.scamgraph.graph.repository;

import com.scamgraph.graph.model.IndicatorEdge;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;
import java.util.Optional;

@Repository
public interface IndicatorEdgeRepository extends JpaRepository<IndicatorEdge, Long> {

    Optional<IndicatorEdge> findBySourceIdAndTargetId(Long sourceId, Long targetId);

    List<IndicatorEdge> findBySourceIdOrTargetId(Long sourceId, Long targetId);

    @Query("""
        SELECT e FROM IndicatorEdge e
        WHERE e.source.id IN :ids OR e.target.id IN :ids
        """)
    List<IndicatorEdge> findByIndicatorIds(List<Long> ids);
}
