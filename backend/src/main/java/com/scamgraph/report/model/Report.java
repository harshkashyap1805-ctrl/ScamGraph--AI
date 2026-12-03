package com.scamgraph.report.model;

import com.scamgraph.auth.model.AppUser;
import com.scamgraph.graph.model.FraudCluster;
import com.scamgraph.graph.model.Indicator;
import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.Set;

@Entity
@Table(name = "reports")
@Getter @Setter @NoArgsConstructor @AllArgsConstructor @Builder
public class Report {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 500)
    private String title;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Column(name = "raw_text", columnDefinition = "TEXT")
    private String rawText;

    /** Stored already masked: +91-98XXX-XX123 */
    @Column(name = "reporter_phone", length = 30)
    private String reporterPhone;

    /** SHA-256 of rawText for duplicate detection */
    @Column(name = "content_hash", nullable = false, length = 64)
    private String contentHash;

    @Column(name = "risk_score", nullable = false)
    private int riskScore = 0;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_band", nullable = false, length = 20)
    private RiskBand riskBand = RiskBand.LOW;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Label label = Label.UNKNOWN;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "cluster_id")
    private FraudCluster cluster;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "submitted_by")
    private AppUser submittedBy;

    @ManyToMany(fetch = FetchType.LAZY)
    @JoinTable(
        name = "report_indicators",
        joinColumns        = @JoinColumn(name = "report_id"),
        inverseJoinColumns = @JoinColumn(name = "indicator_id")
    )
    @Builder.Default
    private Set<Indicator> indicators = new HashSet<>();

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

    public enum RiskBand { LOW, MEDIUM, HIGH, CRITICAL }
    public enum Label    { SCAM, LEGITIMATE, UNKNOWN }
}
