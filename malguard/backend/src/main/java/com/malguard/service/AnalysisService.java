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

    private final AnalysisRepository     analysisRepository;
    private final SampleRepository       sampleRepository;
    private final UserRepository         userRepository;
    private final BehaviorLogRepository  behaviorLogRepository;
    private final NetworkLogRepository   networkLogRepository;
    private final WebClient.Builder      webClientBuilder;

    @Value("${malguard.python-analysis-url}")
    private String pythonServerUrl;

    public Long requestAnalysis(Sample sample) {
        Analysis analysis = Analysis.builder()
                .sample(sample)
                .status(Analysis.AnalysisStatus.PENDING)
                .build();
        Analysis saved = analysisRepository.save(analysis);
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
        client.post().uri("/analyze").bodyValue(payload).retrieve()
                .bodyToMono(Map.class)
                .doOnError(e -> {
                    log.error("Python 분석 서버 오류: {}", e.getMessage());
                    updateStatus(analysisId, Analysis.AnalysisStatus.FAILED);
                })
                .subscribe();
    }

    @SuppressWarnings("unchecked")
    public void saveAnalysisResult(Long analysisId, Map<String, Object> result) {
        Analysis analysis = analysisRepository.findById(analysisId)
                .orElseThrow(() -> new IllegalArgumentException("분석 ID 없음: " + analysisId));

        analysis.setStatus(Analysis.AnalysisStatus.COMPLETED);
        analysis.setRiskScore((Integer) result.get("risk_score"));
        analysis.setAiSummary((String) result.get("ai_summary"));
        analysis.setCompletedAt(LocalDateTime.now());

        // 악성코드 유형
        String mtype = (String) result.getOrDefault("malware_type", "UNKNOWN");
        try { analysis.setMalwareType(Analysis.MalwareType.valueOf(mtype)); }
        catch (Exception e) { analysis.setMalwareType(Analysis.MalwareType.UNKNOWN); }

        // 각종 분석 결과 JSON
        if (result.containsKey("static_analysis"))
            analysis.setStaticAnalysis((Map<String, Object>) result.get("static_analysis"));
        if (result.containsKey("score_breakdown"))
            analysis.setScoreBreakdown((List<Map<String, Object>>) result.get("score_breakdown"));
        if (result.containsKey("yara_result"))
            analysis.setYaraResult((Map<String, Object>) result.get("yara_result"));
        if (result.containsKey("ioc_result"))
            analysis.setIocResult((Map<String, Object>) result.get("ioc_result"));
        if (result.containsKey("vt_result") && result.get("vt_result") != null)
            analysis.setVtResult((Map<String, Object>) result.get("vt_result"));
        if (result.containsKey("mitre_attack_ids"))
            analysis.setMitreAttackIds((List<String>) result.get("mitre_attack_ids"));

        analysisRepository.save(analysis);

        // BehaviorLog 저장
        List<Map<String, Object>> bLogs = (List<Map<String, Object>>) result.getOrDefault("behavior_logs", List.of());
        for (Map<String, Object> b : bLogs) {
            try {
                BehaviorLog bl = BehaviorLog.builder()
                        .analysis(analysis)
                        .actionType(BehaviorLog.ActionType.valueOf((String) b.get("action_type")))
                        .detail((String) b.get("detail"))
                        .riskWeight((Integer) b.get("risk_weight"))
                        .build();
                behaviorLogRepository.save(bl);
            } catch (Exception e) {
                log.warn("BehaviorLog 저장 실패: {}", e.getMessage());
            }
        }

        // NetworkLog 저장
        List<Map<String, Object>> nLogs = (List<Map<String, Object>>) result.getOrDefault("network_logs", List.of());
        for (Map<String, Object> n : nLogs) {
            NetworkLog nl = NetworkLog.builder()
                    .analysis(analysis)
                    .ip((String) n.get("ip"))
                    .domain((String) n.get("domain"))
                    .protocol((String) n.get("protocol"))
                    .port(n.get("port") != null ? (Integer) n.get("port") : null)
                    .isMalicious((Boolean) n.getOrDefault("is_malicious", false))
                    .build();
            networkLogRepository.save(nl);
        }

        log.info("분석 결과 저장 완료: id={}, score={}, type={}", analysisId, analysis.getRiskScore(), mtype);
    }

    public Map<String, Object> getLatestAnalysis(Long sampleId) {
        Analysis a = analysisRepository.findTopBySample_SampleIdOrderByAnalysisTimeDesc(sampleId)
                .orElseThrow(() -> new IllegalArgumentException("분석 결과 없음"));
        return buildResponse(a);
    }

    public List<Map<String, Object>> getUserHistory(String email) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("사용자 없음"));
        return sampleRepository.findByUploadedBy_UserIdOrderByUploadTimeDesc(user.getUserId())
                .stream().map(s -> {
                    Map<String, Object> item = new LinkedHashMap<>();
                    item.put("sampleId",  s.getSampleId());
                    item.put("filename",  s.getOriginalFilename());
                    item.put("sha256",    s.getSha256());
                    item.put("uploadTime", s.getUploadTime());
                    analysisRepository.findTopBySample_SampleIdOrderByAnalysisTimeDesc(s.getSampleId())
                            .ifPresent(a -> {
                                item.put("status",      a.getStatus());
                                item.put("riskScore",   a.getRiskScore());
                                item.put("riskLevel",   a.getRiskLevel());
                                item.put("malwareType", a.getMalwareType());
                            });
                    return item;
                }).toList();
    }

    private void updateStatus(Long id, Analysis.AnalysisStatus status) {
        analysisRepository.findById(id).ifPresent(a -> {
            a.setStatus(status); analysisRepository.save(a);
        });
    }

    private Map<String, Object> buildResponse(Analysis a) {
        Map<String, Object> res = new LinkedHashMap<>();
        res.put("analysisId",     a.getAnalysisId());
        res.put("status",         a.getStatus());
        res.put("riskScore",      a.getRiskScore());
        res.put("riskLevel",      a.getRiskLevel());
        res.put("malwareType",    a.getMalwareType());
        res.put("aiSummary",      a.getAiSummary());
        res.put("scoreBreakdown", a.getScoreBreakdown());
        res.put("staticAnalysis", a.getStaticAnalysis());
        res.put("yaraResult",     a.getYaraResult());
        res.put("iocResult",      a.getIocResult());
        res.put("vtResult",       a.getVtResult());
        res.put("mitreAttackIds", a.getMitreAttackIds());
        res.put("analysisTime",   a.getAnalysisTime());
        res.put("completedAt",    a.getCompletedAt());
        res.put("behaviorLogs",   a.getBehaviorLogs().stream().map(b -> Map.of(
                "actionType", b.getActionType(), "detail", b.getDetail(),
                "riskWeight", b.getRiskWeight(), "timestamp", b.getTimestamp()
        )).toList());
        res.put("networkLogs", a.getNetworkLogs().stream().map(n -> Map.of(
                "ip", n.getIp() != null ? n.getIp() : "",
                "domain", n.getDomain() != null ? n.getDomain() : "",
                "protocol", n.getProtocol(),
                "isMalicious", n.getIsMalicious()
        )).toList());
        return res;
    }
}
