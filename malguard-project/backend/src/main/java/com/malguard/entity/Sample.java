package com.malguard.entity;

import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;

@Entity
@Table(name = "sample")
@Getter @Setter
@NoArgsConstructor @AllArgsConstructor
@Builder
public class Sample {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long sampleId;

    @Column(nullable = false)
    private String filename;

    private String originalFilename;
    private String fileType;
    private Long fileSize;

    @Column(unique = true)
    private String md5;

    @Column(unique = true)
    private String sha1;

    @Column(unique = true)
    private String sha256;

    @Column(nullable = false)
    @Builder.Default
    private LocalDateTime uploadTime = LocalDateTime.now();

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "user_id")
    private User uploadedBy;

    @OneToMany(mappedBy = "sample", cascade = CascadeType.ALL, orphanRemoval = true)
    @Builder.Default
    private List<Analysis> analyses = new ArrayList<>();
}
