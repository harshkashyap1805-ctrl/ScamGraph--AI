package com.scamgraph.detection.model;

import com.scamgraph.auth.model.AppUser;
import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;

@Entity
@Table(name = "scan_results")
@Getter @Setter @NoArgsConstructor @AllArgsConstructor @Builder
public class ScanResult {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING)
    @Column(name = "scan_type", nullable = false, length = 20)
    private ScanType scanType;

    @Column(name = "input_text", nullable = false, columnDefinition = "TEXT")
    private String inputText;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private Label label;

    @Column(nullable = false)
    private double confidence;

    @Column(name = "risk_score", nullable = false)
    private int riskScore;

    @Enumerated(EnumType.STRING)
    @Column(name = "risk_band", nullable = false, length = 20)
    private RiskBand riskBand;

    /** JSON array stored as text, e.g. ["Contains urgency words","Shortened URL"] */
    @Column(columnDefinition = "TEXT")
    private String explanations;

    /** JSON object stored as text — URL lexical features */
    @Column(columnDefinition = "TEXT")
    private String features;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "scanned_by")
    private AppUser scannedBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @PrePersist
    void onCreate() { createdAt = LocalDateTime.now(); }

    public enum ScanType { MESSAGE, URL }
    public enum Label    { SCAM, LEGITIMATE, UNKNOWN, MALICIOUS, SAFE }
    public enum RiskBand { LOW, MEDIUM, HIGH, CRITICAL }
}
