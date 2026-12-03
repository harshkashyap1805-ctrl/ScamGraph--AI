package com.scamgraph.graph.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;

/**
 * Graph edge — two indicators co-appeared in at least one report.
 * weight = number of reports they share.
 */
@Entity
@Table(name = "indicator_edges",
       uniqueConstraints = @UniqueConstraint(columnNames = {"source_id","target_id"}))
@Getter @Setter @NoArgsConstructor @AllArgsConstructor @Builder
public class IndicatorEdge {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "source_id", nullable = false)
    private Indicator source;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "target_id", nullable = false)
    private Indicator target;

    @Column(nullable = false)
    private int weight = 1;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    @PrePersist
    void onCreate() {
        createdAt = LocalDateTime.now();
        updatedAt = LocalDateTime.now();
    }

    @PreUpdate
    void onUpdate() {
        updatedAt = LocalDateTime.now();
    }
}
