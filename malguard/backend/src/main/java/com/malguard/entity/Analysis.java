package com.malguard.entity;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

@Entity
@Table(name = "analysis")
@Getter @Setter
@NoArgsConstructor @AllArgsConstructor
@Builder
public class Analysis {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long analysisId;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "sample_id", nullable = false)
    private Sample sample;

    @Enumerated(EnumType.STRING)
    @Builder.Default
    private AnalysisStatus status = AnalysisStatus.PENDING;

    private Integer riskScore;

    @Enumerated(EnumType.STRING)
    private MalwareType malwareType;

    // 정적 분석 결과
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "jsonb")
    private Map<String, Object> staticAnalysis;

    // 위험도 점수 근거 (Explainable Risk Score)
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "jsonb")
    private List<Map<String, Object>> scoreBreakdown;

    // YARA 스캔 결과
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "jsonb")
    private Map<String, Object> yaraResult;

    // IOC 추출 결과
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "jsonb")
    private Map<String, Object> iocResult;

    // VirusTotal 결과
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "jsonb")
    private Map<String, Object> vtResult;

    // MITRE ATT&CK ID 목록
    @JdbcTypeCode(SqlTypes.JSON)
    @Column(columnDefinition = "jsonb")
    private List<String> mitreAttackIds;

    // AI 분석 요약
    @Column(columnDefinition = "TEXT")
    private String aiSummary;

    @Builder.Default
    private LocalDateTime analysisTime = LocalDateTime.now();
    private LocalDateTime completedAt;

    @OneToMany(mappedBy = "analysis", cascade = CascadeType.ALL, orphanRemoval = true)
    @Builder.Default
    private List<BehaviorLog> behaviorLogs = new ArrayList<>();

    @OneToMany(mappedBy = "analysis", cascade = CascadeType.ALL, orphanRemoval = true)
    @Builder.Default
    private List<NetworkLog> networkLogs = new ArrayList<>();

    public enum AnalysisStatus { PENDING, RUNNING, COMPLETED, FAILED }
    public enum MalwareType { CLEAN, TROJAN, RANSOMWARE, SPYWARE, WORM, BOTNET, BACKDOOR, UNKNOWN }

    public String getRiskLevel() {
        if (riskScore == null) return "UNKNOWN";
        if (riskScore >= 75) return "HIGH";
        if (riskScore >= 40) return "MEDIUM";
        if (riskScore >= 10) return "LOW";
        return "CLEAN";
    }
}
