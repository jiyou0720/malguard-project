package com.malguard.service;

import com.malguard.entity.*;
import com.malguard.repository.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;

import java.time.LocalDateTime;
import java.util.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class AnalysisService {

    private final AnalysisRepository analysisRepository;
    private final SampleRepository sampleRepository;
    private final UserRepository userRepository;
    private final BehaviorLogRepository behaviorLogRepository;
    private final NetworkLogRepository networkLogRepository;
    private final WebClient.Builder webClientBuilder;

    @Value("${malguard.python-analysis-url}")
    private String pythonServerUrl;

    /**
     * 분석 요청 생성 후 Python 서버에 비동기 전달
     */
    public Long requestAnalysis(Sample sample) {
        Analysis analysis = Analysis.builder()
                .sample(sample)
                .status(Analysis.AnalysisStatus.PENDING)
                .build();
        Analysis saved = analysisRepository.save(analysis);

        // 비동기 분석 요청
        triggerPythonAnalysis(saved.getAnalysisId(), sample.getFilename(), sample.getSha256());

        return saved.getAnalysisId();
    }

    @Async
    public void triggerPythonAnalysis(Long analysisId, String filename, String sha256) {
        WebClient client = webClientBuilder.baseUrl(pythonServerUrl).build();

        Map<String, Object> payload = Map.of(
                "analysis_id", analysisId,
                "filename",    filename,
                "sha256",      sha256
        );

        client.post()
                .uri("/analyze")
                .bodyValue(payload)
                .retrieve()
                .bodyToMono(Map.class)
                .doOnError(e -> {
                    log.error("Python 분석 서버 오류: {}", e.getMessage());
                    updateAnalysisStatus(analysisId, Analysis.AnalysisStatus.FAILED);
                })
                .subscribe(result -> log.info("분석 요청 완료: analysisId={}", analysisId));
    }

    /**
     * Python 서버가 분석 완료 후 결과를 콜백으로 전달받아 저장
     */
    @SuppressWarnings("unchecked")
    public void saveAnalysisResult(Long analysisId, Map<String, Object> result) {
        Analysis analysis = analysisRepository.findById(analysisId)
                .orElseThrow(() -> new IllegalArgumentException("분석 ID를 찾을 수 없습니다."));

        analysis.setStatus(Analysis.AnalysisStatus.COMPLETED);
        analysis.setRiskScore((Integer) result.get("risk_score"));
        analysis.setAiSummary((String) result.get("ai_summary"));
        analysis.setCompletedAt(LocalDateTime.now());

        String malwareTypeStr = (String) result.getOrDefault("malware_type", "UNKNOWN");
        analysis.setMalwareType(Analysis.MalwareType.valueOf(malwareTypeStr));

        // staticAnalysis JSON 저장
        if (result.containsKey("static_analysis")) {
            analysis.setStaticAnalysis((Map<String, Object>) result.get("static_analysis"));
        }

        // MITRE ATT&CK
        if (result.containsKey("mitre_attack_ids")) {
            analysis.setMitreAttackIds((List<String>) result.get("mitre_attack_ids"));
        }

        analysisRepository.save(analysis);

        // BehaviorLog 저장
        if (result.containsKey("behavior_logs")) {
            List<Map<String, Object>> logs = (List<Map<String, Object>>) result.get("behavior_logs");
            for (Map<String, Object> log : logs) {
                BehaviorLog bl = BehaviorLog.builder()
                        .analysis(analysis)
                        .actionType(BehaviorLog.ActionType.valueOf((String) log.get("action_type")))
                        .detail((String) log.get("detail"))
                        .riskWeight((Integer) log.get("risk_weight"))
                        .build();
                behaviorLogRepository.save(bl);
            }
        }

        // NetworkLog 저장
        if (result.containsKey("network_logs")) {
            List<Map<String, Object>> nets = (List<Map<String, Object>>) result.get("network_logs");
            for (Map<String, Object> net : nets) {
                NetworkLog nl = NetworkLog.builder()
                        .analysis(analysis)
                        .ip((String) net.get("ip"))
                        .domain((String) net.get("domain"))
                        .protocol((String) net.get("protocol"))
                        .port(net.get("port") != null ? (Integer) net.get("port") : null)
                        .isMalicious((Boolean) net.getOrDefault("is_malicious", false))
                        .build();
                networkLogRepository.save(nl);
            }
        }

        log.info("분석 결과 저장 완료: analysisId={}, riskScore={}", analysisId, analysis.getRiskScore());
    }

    public Map<String, Object> getLatestAnalysis(Long sampleId) {
        Analysis analysis = analysisRepository
                .findTopBySample_SampleIdOrderByAnalysisTimeDesc(sampleId)
                .orElseThrow(() -> new IllegalArgumentException("분석 결과를 찾을 수 없습니다."));

        return buildAnalysisResponse(analysis);
    }

    public List<Map<String, Object>> getUserHistory(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("사용자를 찾을 수 없습니다."));

        List<Sample> samples = sampleRepository.findByUploadedBy_UserIdOrderByUploadTimeDesc(user.getUserId());

        return samples.stream()
                .map(s -> {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("sampleId", s.getSampleId());
                    item.put("filename", s.getOriginalFilename());
                    item.put("sha256", s.getSha256());
                    item.put("uploadTime", s.getUploadTime());

                    analysisRepository.findTopBySample_SampleIdOrderByAnalysisTimeDesc(s.getSampleId())
                            .ifPresent(a -> {
                                item.put("status", a.getStatus());
                                item.put("riskScore", a.getRiskScore());
                                item.put("riskLevel", a.getRiskLevel());
                                item.put("malwareType", a.getMalwareType());
                            });
                    return item;
                })
                .toList();
    }

    private void updateAnalysisStatus(Long analysisId, Analysis.AnalysisStatus status) {
        analysisRepository.findById(analysisId).ifPresent(a -> {
            a.setStatus(status);
            analysisRepository.save(a);
        });
    }

    private Map<String, Object> buildAnalysisResponse(Analysis a) {
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("analysisId",     a.getAnalysisId());
        res.put("status",         a.getStatus());
        res.put("riskScore",      a.getRiskScore());
        res.put("riskLevel",      a.getRiskLevel());
        res.put("malwareType",    a.getMalwareType());
        res.put("aiSummary",      a.getAiSummary());
        res.put("staticAnalysis", a.getStaticAnalysis());
        res.put("mitreAttackIds", a.getMitreAttackIds());
        res.put("analysisTime",   a.getAnalysisTime());
        res.put("completedAt",    a.getCompletedAt());
        res.put("behaviorLogs",   a.getBehaviorLogs().stream().map(b -> Map.of(
                "actionType", b.getActionType(),
                "detail",     b.getDetail(),
                "riskWeight", b.getRiskWeight(),
                "timestamp",  b.getTimestamp()
        )).toList());
        res.put("networkLogs", a.getNetworkLogs().stream().map(n -> Map.of(
                "ip",          n.getIp() != null ? n.getIp() : "",
                "domain",      n.getDomain() != null ? n.getDomain() : "",
                "protocol",    n.getProtocol(),
                "isMalicious", n.getIsMalicious()
        )).toList());
        return res;
    }
}
