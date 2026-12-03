package com.scamgraph.graph.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;

/**
 * Pre-computed connected component of the indicator graph.
 */
@Entity
@Table(name = "clusters")
@Getter @Setter @NoArgsConstructor @AllArgsConstructor @Builder
public class FraudCluster {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String name;

    @Column(name = "report_count", nullable = false)
    private int reportCount = 0;

    @Column(name = "node_count", nullable = false)
    private int nodeCount = 0;

    @Column(name = "top_indicator", length = 1000)
    private String topIndicator;

    @Column(name = "computed_at", nullable = false)
    private LocalDateTime computedAt;

    @PrePersist
    @PreUpdate
    void onTouch() {
        computedAt = LocalDateTime.now();
    }
}
