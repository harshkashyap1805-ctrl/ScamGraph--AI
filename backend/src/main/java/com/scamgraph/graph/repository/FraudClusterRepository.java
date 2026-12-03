package com.scamgraph.graph.repository;

import com.scamgraph.graph.model.FraudCluster;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface FraudClusterRepository extends JpaRepository<FraudCluster, Long> {

    @Query("SELECT c FROM FraudCluster c ORDER BY c.reportCount DESC")
    List<FraudCluster> findAllOrderByReportCountDesc();

    /** Called before a full recompute to detach reports, then delete all clusters. */
    @Modifying
    @Query("UPDATE Report r SET r.cluster = null WHERE r.cluster IS NOT NULL")
    void detachAllReports();
}
