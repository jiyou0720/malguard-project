package com.malguard.controller;

import com.malguard.entity.Sample;
import com.malguard.service.*;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.multipart.MultipartFile;

import java.util.Map;

@RestController
@RequestMapping("/api/samples")
@RequiredArgsConstructor
public class SampleController {

    private final SampleService sampleService;
    private final AnalysisService analysisService;

    /**
     * 파일 업로드 + 분석 요청
     */
    @PostMapping("/upload")
    public ResponseEntity<?> uploadAndAnalyze(
            @RequestParam("file") MultipartFile file,
            @AuthenticationPrincipal UserDetails userDetails
    ) {
        try {
            Sample sample = sampleService.uploadSample(file, userDetails.getUsername());
            // 비동기 분석 요청
            Long analysisId = analysisService.requestAnalysis(sample);

            return ResponseEntity.ok(Map.of(
                    "sampleId",    sample.getSampleId(),
                    "analysisId",  analysisId,
                    "sha256",      sample.getSha256(),
                    "filename",    sample.getOriginalFilename(),
                    "message",     "분석이 시작되었습니다."
            ));
        } catch (IllegalArgumentException e) {
            return ResponseEntity.badRequest().body(Map.of("error", e.getMessage()));
        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(Map.of("error", "서버 오류가 발생했습니다."));
        }
    }

    /**
     * 분석 결과 조회
     */
    @GetMapping("/{sampleId}/analysis")
    public ResponseEntity<?> getAnalysis(@PathVariable Long sampleId) {
        return ResponseEntity.ok(analysisService.getLatestAnalysis(sampleId));
    }

    /**
     * 내 분석 이력
     */
    @GetMapping("/history")
    public ResponseEntity<?> getHistory(@AuthenticationPrincipal UserDetails userDetails) {
        return ResponseEntity.ok(analysisService.getUserHistory(userDetails.getUsername()));
    }
}
