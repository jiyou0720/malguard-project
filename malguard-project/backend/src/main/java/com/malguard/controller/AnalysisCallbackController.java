package com.malguard.controller;

import com.malguard.service.AnalysisService;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * Python 분석 서버가 분석 완료 후 결과를 POST로 전달하는 콜백 엔드포인트
 * 내부 서비스 간 통신이므로 JWT 인증 없이 허용 (SecurityConfig에서 permitAll 추가 필요)
 */
@RestController
@RequestMapping("/internal")
@RequiredArgsConstructor
public class AnalysisCallbackController {

    private final AnalysisService analysisService;

    @PostMapping("/analysis/callback")
    public ResponseEntity<?> receiveResult(
            @RequestParam Long analysisId,
            @RequestBody Map<String, Object> result
    ) {
        analysisService.saveAnalysisResult(analysisId, result);
        return ResponseEntity.ok(Map.of("message", "결과 저장 완료"));
    }
}
