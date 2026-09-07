package com.malguard.service;

import com.itextpdf.io.font.PdfEncodings;
import com.itextpdf.kernel.colors.ColorConstants;
import com.itextpdf.kernel.colors.DeviceRgb;
import com.itextpdf.kernel.font.PdfFont;
import com.itextpdf.kernel.font.PdfFontFactory;
import com.itextpdf.kernel.pdf.PdfDocument;
import com.itextpdf.kernel.pdf.PdfWriter;
import com.itextpdf.layout.Document;
import com.itextpdf.layout.borders.SolidBorder;
import com.itextpdf.layout.element.Cell;
import com.itextpdf.layout.element.Paragraph;
import com.itextpdf.layout.element.Table;
import com.itextpdf.layout.properties.TextAlignment;
import com.itextpdf.layout.properties.UnitValue;
import com.malguard.entity.Analysis;
import com.malguard.entity.BehaviorLog;
import com.malguard.entity.NetworkLog;
import com.malguard.entity.Sample;
import com.malguard.repository.AnalysisRepository;
import com.malguard.repository.SampleRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;

@Service
@RequiredArgsConstructor
@Slf4j
public class ReportService {

    private final SampleRepository   sampleRepository;
    private final AnalysisRepository analysisRepository;

    // ── 색상 팔레트 ──────────────────────────────────────────
    private static final DeviceRgb COLOR_EMERALD = new DeviceRgb(16,  185, 129);
    private static final DeviceRgb COLOR_RED     = new DeviceRgb(239, 68,  68);
    private static final DeviceRgb COLOR_ORANGE  = new DeviceRgb(249, 115, 22);
    private static final DeviceRgb COLOR_YELLOW  = new DeviceRgb(234, 179, 8);
    private static final DeviceRgb COLOR_GRAY    = new DeviceRgb(107, 114, 128);
    private static final DeviceRgb COLOR_LIGHT   = new DeviceRgb(243, 244, 246);
    private static final DeviceRgb COLOR_BLUE    = new DeviceRgb(59,  130, 246);

    private static final DateTimeFormatter FMT      = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private static final DateTimeFormatter FMT_TIME = DateTimeFormatter.ofPattern("HH:mm:ss");

    // ── 폰트 로드 (한글 지원) ────────────────────────────────
    private PdfFont loadFont(boolean bold) {
        try {
            String fontFile = bold ? "fonts/NanumGothicBold.ttf" : "fonts/NanumGothic.ttf";
            byte[] fontBytes = new ClassPathResource(fontFile).getInputStream().readAllBytes();
            return PdfFontFactory.createFont(fontBytes, PdfEncodings.IDENTITY_H);
        } catch (IOException e) {
            log.warn("나눔폰트 로드 실패 - 기본 폰트 사용: {}", e.getMessage());
            try {
                return PdfFontFactory.createFont(
                        bold ? com.itextpdf.io.font.constants.StandardFonts.HELVETICA_BOLD
                             : com.itextpdf.io.font.constants.StandardFonts.HELVETICA
                );
            } catch (IOException ex) {
                throw new RuntimeException("폰트 로드 실패", ex);
            }
        }
    }

    public byte[] generateReport(Long sampleId) throws Exception {
        Sample sample = sampleRepository.findById(sampleId)
                .orElseThrow(() -> new IllegalArgumentException("샘플을 찾을 수 없습니다."));

        Analysis analysis = analysisRepository
                .findTopBySample_SampleIdOrderByAnalysisTimeDesc(sampleId)
                .orElseThrow(() -> new IllegalArgumentException("분석 결과를 찾을 수 없습니다."));

        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        PdfWriter   writer = new PdfWriter(baos);
        PdfDocument pdf    = new PdfDocument(writer);
        Document    doc    = new Document(pdf);

        PdfFont bold    = loadFont(true);
        PdfFont regular = loadFont(false);

        doc.setMargins(40, 40, 40, 40);

        // ── 헤더 ─────────────────────────────────────────────
        doc.add(new Paragraph("MalGuard Sandbox")
                .setFont(bold).setFontSize(22)
                .setFontColor(COLOR_EMERALD)
                .setTextAlignment(TextAlignment.CENTER));

        doc.add(new Paragraph("악성코드 분석 보고서 / Malware Analysis Report")
                .setFont(regular).setFontSize(11)
                .setFontColor(COLOR_GRAY)
                .setTextAlignment(TextAlignment.CENTER)
                .setMarginBottom(20));

        // ── 1. 파일 정보 ─────────────────────────────────────
        doc.add(sectionTitle("1. 파일 정보 (File Information)", bold));
        Table infoTable = twoColTable();
        row(infoTable, "파일명",      safe(sample.getOriginalFilename()), bold, regular);
        row(infoTable, "파일 크기",   String.format("%.1f KB", sample.getFileSize() / 1024.0), bold, regular);
        row(infoTable, "파일 유형",   safe(sample.getFileType()), bold, regular);
        row(infoTable, "업로드 시각", sample.getUploadTime().format(FMT), bold, regular);
        row(infoTable, "MD5",         safe(sample.getMd5()), bold, regular);
        row(infoTable, "SHA1",        safe(sample.getSha1()), bold, regular);
        row(infoTable, "SHA256",      safe(sample.getSha256()), bold, regular);
        doc.add(infoTable);

        // ── 2. 위험도 평가 ────────────────────────────────────
        doc.add(sectionTitle("2. 위험도 평가 (Risk Assessment)", bold));

        int    score = analysis.getRiskScore() != null ? analysis.getRiskScore() : 0;
        String level = analysis.getRiskLevel();
        String mtype = analysis.getMalwareType() != null ? analysis.getMalwareType().name() : "UNKNOWN";

        DeviceRgb riskColor = switch (level) {
            case "HIGH"   -> COLOR_RED;
            case "MEDIUM" -> COLOR_ORANGE;
            case "LOW"    -> COLOR_YELLOW;
            default       -> COLOR_EMERALD;
        };

        doc.add(new Paragraph("위험도 점수: " + score + " / 100   [" + level + "]")
                .setFont(bold).setFontSize(16).setFontColor(riskColor).setMarginBottom(4));

        doc.add(new Paragraph("악성코드 유형: " + mtype)
                .setFont(regular).setFontSize(11)
                .setFontColor(ColorConstants.DARK_GRAY).setMarginBottom(8));

        if (analysis.getAiSummary() != null && !analysis.getAiSummary().isBlank()) {
            doc.add(new Paragraph("🤖 AI 분석 요약").setFont(bold).setFontSize(11));
            doc.add(new Paragraph(analysis.getAiSummary())
                    .setFont(regular).setFontSize(10)
                    .setFontColor(ColorConstants.DARK_GRAY).setMarginBottom(10));
        }

        // ── 3. MITRE ATT&CK ───────────────────────────────────
        List<String> mitreIds = analysis.getMitreAttackIds();
        if (mitreIds != null && !mitreIds.isEmpty()) {
            doc.add(sectionTitle("3. MITRE ATT&CK 매핑", bold));
            Table mt = new Table(UnitValue.createPercentArray(new float[]{20, 80}))
                    .useAllAvailableWidth().setMarginBottom(10);
            mt.addHeaderCell(hCell("기법 ID", bold));
            mt.addHeaderCell(hCell("참조 URL", bold));
            for (String id : mitreIds) {
                mt.addCell(cell(id, bold));
                mt.addCell(new Cell().add(new Paragraph(
                        "https://attack.mitre.org/techniques/" + id.replace(".", "/"))
                        .setFont(regular).setFontSize(9).setFontColor(COLOR_BLUE)));
            }
            doc.add(mt);
        }

        // ── 4. 정적 분석 ──────────────────────────────────────
        doc.add(sectionTitle("4. 정적 분석 (Static Analysis)", bold));
        Map<String, Object> sa = analysis.getStaticAnalysis();
        if (sa != null) {
            Table saTable = twoColTable();
            row(saTable, "PE 파일 여부",   String.valueOf(sa.getOrDefault("is_pe",     "-")), bold, regular);
            row(saTable, "패킹 여부",      String.valueOf(sa.getOrDefault("is_packed", "-")), bold, regular);

            @SuppressWarnings("unchecked")
            List<String> suspImports = (List<String>) sa.get("suspicious_imports");
            row(saTable, "의심 API 함수",
                    suspImports != null && !suspImports.isEmpty()
                            ? String.join(", ", suspImports) : "없음",
                    bold, regular);

            @SuppressWarnings("unchecked")
            List<String> suspStrings = (List<String>) sa.get("suspicious_strings");
            row(saTable, "의심 문자열",
                    suspStrings != null && !suspStrings.isEmpty()
                            ? String.join(", ", suspStrings.stream().limit(5).toList()) : "없음",
                    bold, regular);
            doc.add(saTable);
        } else {
            doc.add(new Paragraph("정적 분석 데이터가 없습니다.")
                    .setFont(regular).setFontSize(10).setFontColor(COLOR_GRAY).setMarginBottom(10));
        }

        // ── 5. 행위 로그 ──────────────────────────────────────
        List<BehaviorLog> behaviorLogs = analysis.getBehaviorLogs();
        if (behaviorLogs != null && !behaviorLogs.isEmpty()) {
            doc.add(sectionTitle("5. 행위 분석 로그 (Behavior Log)", bold));
            Table bt = new Table(UnitValue.createPercentArray(new float[]{22, 52, 10, 16}))
                    .useAllAvailableWidth().setMarginBottom(10);
            bt.addHeaderCell(hCell("행위 유형",   bold));
            bt.addHeaderCell(hCell("상세 내용",   bold));
            bt.addHeaderCell(hCell("가중치",      bold));
            bt.addHeaderCell(hCell("시각",        bold));
            for (BehaviorLog b : behaviorLogs) {
                bt.addCell(cell(b.getActionType().name(),           regular));
                bt.addCell(cell(safe(b.getDetail()),                regular));
                bt.addCell(cell(String.valueOf(b.getRiskWeight()),  regular));
                bt.addCell(cell(b.getTimestamp().format(FMT_TIME), regular));
            }
            doc.add(bt);
        }

        // ── 6. 네트워크 행위 ──────────────────────────────────
        List<NetworkLog> networkLogs = analysis.getNetworkLogs();
        if (networkLogs != null && !networkLogs.isEmpty()) {
            doc.add(sectionTitle("6. 네트워크 행위 (Network Activity)", bold));
            Table nt = new Table(UnitValue.createPercentArray(new float[]{28, 28, 14, 14, 16}))
                    .useAllAvailableWidth().setMarginBottom(10);
            nt.addHeaderCell(hCell("도메인/IP",  bold));
            nt.addHeaderCell(hCell("URL",        bold));
            nt.addHeaderCell(hCell("프로토콜",   bold));
            nt.addHeaderCell(hCell("포트",       bold));
            nt.addHeaderCell(hCell("악성 여부",  bold));
            for (NetworkLog n : networkLogs) {
                String host = n.getDomain() != null ? n.getDomain() : safe(n.getIp());
                nt.addCell(cell(host, regular));
                nt.addCell(cell(safe(n.getUrl()), regular));
                nt.addCell(cell(safe(n.getProtocol()), regular));
                nt.addCell(cell(n.getPort() != null ? String.valueOf(n.getPort()) : "-", regular));
                boolean mal = Boolean.TRUE.equals(n.getIsMalicious());
                nt.addCell(new Cell().add(new Paragraph(mal ? "악성" : "정상")
                        .setFont(bold).setFontSize(9)
                        .setFontColor(mal ? COLOR_RED : COLOR_EMERALD)));
            }
            doc.add(nt);
        }

        // ── 7. 대응 방안 ──────────────────────────────────────
        doc.add(sectionTitle("7. 대응 방안 (Recommended Actions)", bold));
        for (String action : getRecommendedActions(level, mtype)) {
            doc.add(new Paragraph("• " + action)
                    .setFont(regular).setFontSize(10)
                    .setFontColor(ColorConstants.DARK_GRAY)
                    .setMarginLeft(10));
        }

        // ── 푸터 ─────────────────────────────────────────────
        doc.add(new Paragraph(
                "\n\nMalGuard Sandbox  |  생성 시각: " + java.time.LocalDateTime.now().format(FMT))
                .setFont(regular).setFontSize(8)
                .setFontColor(COLOR_GRAY)
                .setTextAlignment(TextAlignment.CENTER));

        doc.close();
        return baos.toByteArray();
    }

    // ── 헬퍼 ─────────────────────────────────────────────────

    private Paragraph sectionTitle(String text, PdfFont bold) {
        return new Paragraph(text)
                .setFont(bold).setFontSize(13)
                .setFontColor(COLOR_EMERALD)
                .setBorderBottom(new SolidBorder(COLOR_EMERALD, 0.5f))
                .setMarginTop(14).setMarginBottom(6);
    }

    private Table twoColTable() {
        return new Table(UnitValue.createPercentArray(new float[]{28, 72}))
                .useAllAvailableWidth().setMarginBottom(10);
    }

    private void row(Table table, String key, String value, PdfFont bold, PdfFont regular) {
        table.addCell(new Cell().add(new Paragraph(key).setFont(bold).setFontSize(10))
                .setBackgroundColor(COLOR_LIGHT));
        table.addCell(new Cell().add(new Paragraph(value).setFont(regular).setFontSize(10)));
    }

    private Cell hCell(String text, PdfFont bold) {
        return new Cell().add(new Paragraph(text).setFont(bold).setFontSize(10))
                .setBackgroundColor(COLOR_LIGHT);
    }

    private Cell cell(String text, PdfFont font) {
        return new Cell().add(new Paragraph(text).setFont(font).setFontSize(9));
    }

    private String safe(Object val) { return val != null ? val.toString() : "-"; }

    private List<String> getRecommendedActions(String level, String mtype) {
        return switch (mtype) {
            case "RANSOMWARE" -> List.of(
                    "즉시 네트워크에서 해당 시스템을 격리하세요.",
                    "백업 데이터에서 복구를 시도하세요.",
                    "보안 팀 및 관계 기관(KISA 118)에 즉시 신고하세요.",
                    "피해 확산 방지를 위해 공유 드라이브 연결을 해제하세요."
            );
            case "SPYWARE" -> List.of(
                    "해당 시스템의 모든 계정 비밀번호를 즉시 변경하세요.",
                    "네트워크 트래픽을 모니터링하여 데이터 유출 여부를 확인하세요.",
                    "전체 시스템 보안 스캔을 수행하세요."
            );
            case "BACKDOOR", "TROJAN" -> List.of(
                    "시스템을 네트워크에서 격리하세요.",
                    "외부 C2 서버와의 통신을 방화벽에서 차단하세요.",
                    "시스템 재설치를 권고합니다."
            );
            default -> switch (level) {
                case "HIGH"   -> List.of("즉시 격리 후 정밀 분석을 권고합니다.", "보안 팀에 즉시 보고하세요.");
                case "MEDIUM" -> List.of("추가 정밀 분석이 필요합니다.", "해당 파일 실행을 자제하세요.");
                case "LOW"    -> List.of("주의 관찰이 필요합니다.", "파일 출처를 재확인하세요.");
                default       -> List.of("위협이 탐지되지 않았습니다.", "정기적인 보안 점검을 유지하세요.");
            };
        };
    }
}
