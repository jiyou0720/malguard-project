package com.malguard.entity;

import jakarta.persistence.*;
import lombok.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "behavior_log")
@Getter @Setter
@NoArgsConstructor @AllArgsConstructor
@Builder
public class BehaviorLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long logId;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "analysis_id", nullable = false)
    private Analysis analysis;

    @Enumerated(EnumType.STRING)
    private ActionType actionType;

    @Column(columnDefinition = "TEXT")
    private String detail;

    private Integer riskWeight;   // 이 행위의 위험도 가중치

    @Builder.Default
    private LocalDateTime timestamp = LocalDateTime.now();

    public enum ActionType {
        PROCESS_CREATE, FILE_CREATE, FILE_DELETE, FILE_MODIFY,
        REGISTRY_CREATE, REGISTRY_MODIFY, PRIVILEGE_ESCALATION,
        API_CALL, AUTORUN_REGISTER
    }
}
