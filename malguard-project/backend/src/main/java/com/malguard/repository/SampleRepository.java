package com.malguard.repository;

import com.malguard.entity.Sample;
import org.springframework.data.jpa.repository.JpaRepository;
import java.util.List;
import java.util.Optional;

public interface SampleRepository extends JpaRepository<Sample, Long> {
    Optional<Sample> findBySha256(String sha256);
    List<Sample> findByUploadedBy_UserIdOrderByUploadTimeDesc(Long userId);
}
