import React, { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import {
  ShieldAlert, ShieldCheck, Loader2, Network, FileCode,
  Activity, Download, AlertTriangle, Search, Bug, BarChart2
} from "lucide-react";
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell
} from "recharts";
import { getAnalysis, downloadReport } from "../api";
import { AnalysisResult, ScoreBreakdown } from "../types";

// ── 색상 유틸 ─────────────────────────────────────────────────
const RISK_COLOR: Record<string, string> = {
  HIGH: "text-red-400", MEDIUM: "text-orange-400",
  LOW:  "text-yellow-400", CLEAN: "text-emerald-400", UNKNOWN: "text-gray-400",
};
const RISK_BG: Record<string, string> = {
  HIGH: "bg-red-500/10 border-red-600", MEDIUM: "bg-orange-500/10 border-orange-600",
  LOW:  "bg-yellow-500/10 border-yellow-600", CLEAN: "bg-emerald-500/10 border-emerald-600",
  UNKNOWN: "bg-gray-700 border-gray-600",
};
const CATEGORY_COLOR: Record<string, string> = {
  "랜섬웨어":     "#ef4444",
  "프로세스 인젝션": "#f97316",
  "스파이웨어":   "#eab308",
  "지속성":       "#a855f7",
  "네트워크":     "#3b82f6",
  "VirusTotal":   "#ec4899",
  "YARA":         "#06b6d4",
  "IOC":          "#14b8a6",
  "실행":         "#f59e0b",
  "난독화":       "#8b5cf6",
  "권한 상승":    "#dc2626",
  "API":          "#64748b",
};

export default function ResultPage() {
  const { sampleId } = useParams<{ sampleId: string }>();
  const [result,     setResult]     = useState<AnalysisResult | null>(null);
  const [pdfLoading, setPdfLoading] = useState(false);
  const [error,      setError]      = useState("");

  useEffect(() => {
    const fetchResult = async () => {
      try {
        const res = await getAnalysis(Number(sampleId));
        setResult(res.data);
        if (["PENDING", "RUNNING"].includes(res.data.status)) {
          setTimeout(fetchResult, 3000);
        }
      } catch {
        setError("분석 결과를 불러오지 못했습니다.");
      }
    };
    fetchResult();
  }, [sampleId]);

  const handleDownloadPdf = async () => {
    setPdfLoading(true);
    try {
      const { downloadReport: dl } = await import("../api");
      const res = await dl(Number(sampleId));
      const url = window.URL.createObjectURL(new Blob([res.data], { type: "application/pdf" }));
      const a = document.createElement("a");
      a.href = url; a.download = `malguard-report-${sampleId}.pdf`; a.click();
      window.URL.revokeObjectURL(url);
    } catch { alert("PDF 생성 중 오류가 발생했습니다."); }
    finally { setPdfLoading(false); }
  };

  if (error) return <div className="p-8 text-red-400">{error}</div>;

  const isPending = result?.status === "PENDING" || result?.status === "RUNNING";
  const level     = result?.riskLevel ?? "UNKNOWN";

  return (
    <div className="p-8 space-y-5 max-w-5xl">
      {/* 상단 제목 + PDF 버튼 */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">분석 결과</h1>
        {result?.status === "COMPLETED" && (
          <button onClick={handleDownloadPdf} disabled={pdfLoading}
            className="flex items-center gap-2 px-4 py-2 bg-gray-800 hover:bg-gray-700 border border-gray-700 text-gray-300 rounded-lg text-sm transition-colors disabled:opacity-50">
            {pdfLoading ? <Loader2 size={15} className="animate-spin" /> : <Download size={15} />}
            PDF 보고서
          </button>
        )}
      </div>

      {/* 분석 중 */}
      {isPending && (
        <div className="flex items-center gap-3 p-4 bg-gray-900 rounded-lg border border-gray-700">
          <Loader2 size={20} className="animate-spin text-emerald-400" />
          <span className="text-gray-300 text-sm">분석이 진행 중입니다. 자동으로 갱신됩니다...</span>
        </div>
      )}

      {result && !isPending && (
        <>
          {/* ── 위험도 요약 카드 ─────────────────────────── */}
          <div className={`p-6 rounded-xl border ${RISK_BG[level]}`}>
            <div className="flex items-center gap-4 mb-4">
              {level === "CLEAN" || level === "LOW"
                ? <ShieldCheck size={40} className={RISK_COLOR[level]} />
                : <ShieldAlert size={40} className={RISK_COLOR[level]} />
              }
              <div>
                <p className={`text-4xl font-bold ${RISK_COLOR[level]}`}>
                  {result.riskScore ?? "—"}
                  <span className="text-xl font-normal text-gray-400"> / 100</span>
                </p>
                <p className={`text-sm font-semibold mt-0.5 ${RISK_COLOR[level]}`}>
                  {level} · {result.malwareType}
                </p>
              </div>

              {/* VirusTotal 뱃지 */}
              {result.vtResult && (
                <div className="ml-auto text-right">
                  <p className="text-xs text-gray-500 mb-1">VirusTotal</p>
                  <p className={`text-2xl font-bold ${result.vtResult.malicious > 0 ? "text-red-400" : "text-emerald-400"}`}>
                    {result.vtResult.malicious}
                    <span className="text-sm text-gray-500">/{result.vtResult.total_engines}</span>
                  </p>
                  {result.vtResult.threat_label && (
                    <p className="text-xs text-orange-400 mt-0.5">{result.vtResult.threat_label}</p>
                  )}
                </div>
              )}
            </div>

            {/* AI 요약 */}
            {result.aiSummary && (
              <div className="border-t border-white/10 pt-4">
                <p className="text-xs text-gray-500 mb-1">🤖 AI 분석 요약</p>
                <p className="text-gray-300 text-sm leading-relaxed">{result.aiSummary}</p>
              </div>
            )}
          </div>

          {/* ── Explainable Risk Score ───────────────────── */}
          {result.scoreBreakdown && result.scoreBreakdown.length > 0 && (
            <Section title="위험도 점수 근거 (Explainable Risk Score)" icon={<BarChart2 size={15} />}>
              <ScoreBreakdownChart breakdown={result.scoreBreakdown} />
            </Section>
          )}

          {/* ── VirusTotal 상세 ───────────────────────────── */}
          {result.vtResult && result.vtResult.detections.length > 0 && (
            <Section title="VirusTotal 탐지 엔진" icon={<Search size={15} />}>
              <div className="grid grid-cols-2 gap-2">
                {result.vtResult.detections.map((d, i) => (
                  <div key={i} className="flex items-center justify-between p-2 bg-gray-800 rounded text-xs">
                    <span className="text-gray-300 font-medium">{d.engine}</span>
                    <span className="text-red-400 truncate ml-2 max-w-[140px]">{d.result}</span>
                  </div>
                ))}
              </div>
            </Section>
          )}

          {/* ── YARA 스캔 결과 ───────────────────────────── */}
          {result.yaraResult && result.yaraResult.matched_count > 0 && (
            <Section title={`YARA Rule 탐지 (${result.yaraResult.matched_count}건)`} icon={<Bug size={15} />}>
              <div className="space-y-2">
                {result.yaraResult.matches.map((m, i) => (
                  <div key={i} className={`p-3 rounded-lg border text-sm ${
                    m.severity === "HIGH"
                      ? "bg-red-900/20 border-red-800"
                      : "bg-orange-900/20 border-orange-800"
                  }`}>
                    <div className="flex items-center justify-between mb-1">
                      <span className="font-medium text-gray-200">{m.rule}</span>
                      <span className={`text-xs px-2 py-0.5 rounded font-bold ${
                        m.severity === "HIGH" ? "bg-red-600 text-white" : "bg-orange-600 text-white"
                      }`}>{m.severity}</span>
                    </div>
                    <p className="text-gray-400 text-xs">{m.description}</p>
                    {m.mitre.length > 0 && (
                      <div className="flex gap-1 mt-1">
                        {m.mitre.map(id => (
                          <span key={id} className="text-xs px-1.5 py-0.5 bg-purple-900/50 text-purple-300 rounded">
                            {id}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </Section>
          )}

          {/* ── MITRE ATT&CK 매핑 ────────────────────────── */}
          {result.mitreAttackIds?.length > 0 && (
            <Section title="MITRE ATT&CK 매핑" icon={<Activity size={15} />}>
              <div className="flex flex-wrap gap-2">
                {result.mitreAttackIds.map(id => (
                  <a key={id}
                    href={`https://attack.mitre.org/techniques/${id.replace(".", "/")}`}
                    target="_blank" rel="noopener noreferrer"
                    className="px-3 py-1.5 bg-purple-900/40 border border-purple-700 text-purple-300 text-xs rounded hover:bg-purple-800/50 transition-colors">
                    {id}
                  </a>
                ))}
              </div>
            </Section>
          )}

          {/* ── IOC 추출 결과 ─────────────────────────────── */}
          {result.iocResult && result.iocResult.total_count > 0 && (
            <Section title={`IOC 추출 결과 (총 ${result.iocResult.total_count}건)`} icon={<AlertTriangle size={15} />}>
              {/* 악성 IOC 하이라이트 */}
              {result.iocResult.malicious_iocs.length > 0 && (
                <div className="mb-4 space-y-1">
                  <p className="text-xs text-red-400 font-medium mb-2">⚠ 악성 IOC</p>
                  {result.iocResult.malicious_iocs.map((m, i) => (
                    <div key={i} className="flex items-center gap-2 p-2 bg-red-900/20 border border-red-800 rounded text-xs">
                      <span className="text-gray-500 capitalize">[{m.type}]</span>
                      <span className="text-gray-200 font-mono">{m.value}</span>
                      <span className="ml-auto text-red-400">{m.reason}</span>
                    </div>
                  ))}
                </div>
              )}

              {/* IOC 카테고리별 */}
              <div className="grid grid-cols-2 gap-3">
                {(["ip","domain","url","registry","file_path"] as const).map(key => {
                  const items = result.iocResult!.iocs[key] as string[];
                  if (!items || items.length === 0) return null;
                  return (
                    <div key={key} className="bg-gray-800 rounded-lg p-3">
                      <p className="text-xs text-gray-500 uppercase mb-2">{key.replace("_"," ")}</p>
                      {items.slice(0,5).map((v,i) => (
                        <p key={i} className="text-xs text-gray-300 font-mono truncate">{v}</p>
                      ))}
                      {items.length > 5 && (
                        <p className="text-xs text-gray-600 mt-1">+{items.length - 5}개 더...</p>
                      )}
                    </div>
                  );
                })}
              </div>
            </Section>
          )}

          {/* ── 정적 분석 ────────────────────────────────── */}
          {result.staticAnalysis && (
            <Section title="정적 분석" icon={<FileCode size={15} />}>
              <div className="grid grid-cols-4 gap-3 mb-4">
                {[
                  { label: "파일 크기",  value: `${(result.staticAnalysis.file_size/1024).toFixed(1)} KB` },
                  { label: "PE 파일",    value: result.staticAnalysis.is_pe ? "✓" : "✗" },
                  { label: "패킹",       value: result.staticAnalysis.is_packed ? "⚠ 패킹됨" : "정상" },
                  { label: "의심 API",   value: `${result.staticAnalysis.suspicious_imports.length}개` },
                ].map(({ label, value }) => (
                  <div key={label} className="bg-gray-800 rounded p-3 text-center">
                    <p className="text-lg font-bold text-gray-100">{value}</p>
                    <p className="text-xs text-gray-500 mt-1">{label}</p>
                  </div>
                ))}
              </div>
              {result.staticAnalysis.suspicious_imports.length > 0 && (
                <div className="flex flex-wrap gap-1">
                  {result.staticAnalysis.suspicious_imports.map(api => (
                    <span key={api} className="px-2 py-0.5 bg-red-900/40 text-red-300 text-xs rounded font-mono">
                      {api}
                    </span>
                  ))}
                </div>
              )}
            </Section>
          )}

          {/* ── 네트워크 로그 ─────────────────────────────── */}
          {result.networkLogs?.length > 0 && (
            <Section title="네트워크 행위" icon={<Network size={15} />}>
              <div className="space-y-1">
                {result.networkLogs.map((n, i) => (
                  <div key={i} className={`flex items-center justify-between p-2 rounded text-xs ${
                    n.isMalicious ? "bg-red-900/20 border border-red-800" : "bg-gray-800"
                  }`}>
                    <span className="text-gray-300 font-mono">{n.domain || n.ip}</span>
                    <span className="text-gray-500">{n.protocol}</span>
                    {n.isMalicious && <span className="text-red-400 font-bold">악성</span>}
                  </div>
                ))}
              </div>
            </Section>
          )}
        </>
      )}
    </div>
  );
}

// ── Explainable Risk Score 차트 ───────────────────────────────
function ScoreBreakdownChart({ breakdown }: { breakdown: ScoreBreakdown[] }) {
  const top = breakdown.slice(0, 10);
  const data = top.map(b => ({
    label: b.label.length > 28 ? b.label.slice(0, 28) + "…" : b.label,
    score: b.score,
    category: b.category,
  }));

  const total = breakdown.reduce((s, b) => s + b.score, 0);

  return (
    <div>
      {/* 총점 합계 */}
      <div className="flex items-center justify-between mb-4">
        <p className="text-xs text-gray-500">상위 탐지 항목 (점수 높은 순)</p>
        <p className="text-xs text-gray-400">항목 합계: <span className="text-yellow-400 font-bold">{total}점</span></p>
      </div>

      {/* 가로 바 차트 */}
      <ResponsiveContainer width="100%" height={Math.max(200, top.length * 36)}>
        <BarChart data={data} layout="vertical" margin={{ left: 8, right: 40, top: 4, bottom: 4 }}>
          <XAxis type="number" domain={[0, 35]} tick={{ fill: "#6b7280", fontSize: 10 }} />
          <YAxis type="category" dataKey="label" width={220}
            tick={{ fill: "#d1d5db", fontSize: 10 }} />
          <Tooltip
            contentStyle={{ background: "#111827", border: "1px solid #374151", borderRadius: 8 }}
            formatter={(value: number, _: string, props: any) => [
              `+${value}점`, props.payload.category
            ]}
          />
          <Bar dataKey="score" radius={[0, 4, 4, 0]}>
            {data.map((entry, i) => (
              <Cell key={i} fill={CATEGORY_COLOR[entry.category] ?? "#64748b"} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>

      {/* 카테고리 범례 */}
      <div className="flex flex-wrap gap-2 mt-3">
        {[...new Set(top.map(b => b.category))].map(cat => (
          <span key={cat} className="flex items-center gap-1 text-xs text-gray-400">
            <span className="w-2 h-2 rounded-full inline-block"
              style={{ background: CATEGORY_COLOR[cat] ?? "#64748b" }} />
            {cat}
          </span>
        ))}
      </div>
    </div>
  );
}

// ── 공통 섹션 래퍼 ────────────────────────────────────────────
function Section({ title, icon, children }: {
  title: string; icon: React.ReactNode; children: React.ReactNode;
}) {
  return (
    <div className="p-5 bg-gray-900 rounded-xl border border-gray-800">
      <h2 className="flex items-center gap-2 text-sm font-semibold text-gray-300 mb-4">
        {icon} {title}
      </h2>
      {children}
    </div>
  );
}
