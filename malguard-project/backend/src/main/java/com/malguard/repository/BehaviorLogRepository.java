package com.malguard.repository;

import com.malguard.entity.BehaviorLog;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface BehaviorLogRepository extends JpaRepository<BehaviorLog, Long> {
    List<BehaviorLog> findByAnalysis_AnalysisIdOrderByTimestampAsc(Long analysisId);
}
