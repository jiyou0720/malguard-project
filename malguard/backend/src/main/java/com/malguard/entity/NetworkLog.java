package com.malguard.entity;

import jakarta.persistence.*;
import lombok.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "network_log")
@Getter @Setter
@NoArgsConstructor @AllArgsConstructor
@Builder
public class NetworkLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long networkId;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "analysis_id", nullable = false)
    private Analysis analysis;

    private String ip;
    private String domain;
    private String protocol;  // HTTP, HTTPS, DNS, TCP
    private Integer port;
    private String url;
    private Boolean isMalicious;

    @Builder.Default
    private LocalDateTime timestamp = LocalDateTime.now();
}
