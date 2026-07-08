package com.malguard.repository;

import com.malguard.entity.NetworkLog;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;

public interface NetworkLogRepository extends JpaRepository<NetworkLog, Long> {
    List<NetworkLog> findByAnalysis_AnalysisIdOrderByTimestampAsc(Long analysisId);
}
