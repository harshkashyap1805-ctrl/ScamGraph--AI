package com.scamgraph.graph.model;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;

/**
 * Graph node — a unique observable indicator extracted from reports.
 * Types: URL, DOMAIN, PHONE, UPI_ID, IP
 */
@Entity
@Table(name = "indicators",
       uniqueConstraints = @UniqueConstraint(columnNames = {"type","value"}))
@Getter @Setter @NoArgsConstructor @AllArgsConstructor @Builder
public class Indicator {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private IndicatorType type;

    @Column(nullable = false, length = 1000)
    private String value;

    @Column(name = "report_count", nullable = false)
    private int reportCount = 0;

    @Column(name = "first_seen", nullable = false, updatable = false)
    private LocalDateTime firstSeen;

    @Column(name = "last_seen", nullable = false)
    private LocalDateTime lastSeen;

    @PrePersist
    void onCreate() {
        firstSeen = LocalDateTime.now();
        lastSeen  = LocalDateTime.now();
    }

    @PreUpdate
    void onUpdate() {
        lastSeen = LocalDateTime.now();
    }

    public enum IndicatorType { URL, DOMAIN, PHONE, UPI_ID, IP }
}
