package com.malguard.repository;

import com.malguard.entity.Analysis;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
import java.util.Optional;

public interface AnalysisRepository extends JpaRepository<Analysis, Long> {
    List<Analysis> findBySample_SampleIdOrderByAnalysisTimeDesc(Long sampleId);
    Optional<Analysis> findTopBySample_SampleIdOrderByAnalysisTimeDesc(Long sampleId);
}
