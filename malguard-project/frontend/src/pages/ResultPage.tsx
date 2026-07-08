import React from "react";
import { useEffect, useState } from "react";
import { useParams } from "react-router-dom";
import { ShieldAlert, ShieldCheck, Loader2, Network, FileCode, Activity, Download } from "lucide-react";
import { getAnalysis, downloadReport } from "../api";
import { AnalysisResult } from "../types";

const RISK_COLORS: Record<string, string> = {
  CLEAN:   "text-emerald-400",
  LOW:     "text-yellow-400",
  MEDIUM:  "text-orange-400",
  HIGH:    "text-red-400",
  UNKNOWN: "text-gray-400",
};

const RISK_BG: Record<string, string> = {
  CLEAN:   "bg-emerald-500/20 border-emerald-600",
  LOW:     "bg-yellow-500/20 border-yellow-600",
  MEDIUM:  "bg-orange-500/20 border-orange-600",
  HIGH:    "bg-red-500/20 border-red-600",
  UNKNOWN: "bg-gray-700 border-gray-600",
};

export default function ResultPage() {
  const { sampleId } = useParams<{ sampleId: string }>();
  const [result,  setResult]  = useState<AnalysisResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [error,   setError]   = useState("");
  const [pdfLoading, setPdfLoading] = useState(false);

  const handleDownloadPdf = async () => {
    setPdfLoading(true);
    try {
      const res = await downloadReport(Number(sampleId));
      const url = window.URL.createObjectURL(new Blob([res.data], { type: "application/pdf" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `malguard-report-${sampleId}.pdf`;
      a.click();
      window.URL.revokeObjectURL(url);
    } catch {
      alert("PDF 생성 중 오류가 발생했습니다.");
    } finally {
      setPdfLoading(false);
    }
  };

  useEffect(() => {
    const fetchResult = async () => {
      try {
        const res = await getAnalysis(Number(sampleId));
        setResult(res.data);

        // PENDING/RUNNING 이면 3초 후 재조회
        if (["PENDING", "RUNNING"].includes(res.data.status)) {
          setTimeout(fetchResult, 3000);
        } else {
          setLoading(false);
        }
      } catch {
        setError("분석 결과를 불러오지 못했습니다.");
        setLoading(false);
      }
    };
    fetchResult();
  }, [sampleId]);

  if (error) return <div className="p-8 text-red-400">{error}</div>;

  const isPending = result?.status === "PENDING" || result?.status === "RUNNING";
  const level     = result?.riskLevel ?? "UNKNOWN";

  return (
    <div className="p-8 space-y-6 max-w-4xl">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-gray-100">분석 결과</h1>
        {result && result.status === "COMPLETED" && (
          <button
            onClick={handleDownloadPdf}
            disabled={pdfLoading}
            className="flex items-center gap-2 px-4 py-2 bg-gray-800 hover:bg-gray-700 border border-gray-700 text-gray-300 rounded-lg text-sm transition-colors disabled:opacity-50"
          >
            {pdfLoading
              ? <Loader2 size={15} className="animate-spin" />
              : <Download size={15} />}
            PDF 보고서
          </button>
        )}
      </div>

      {isPending && (
        <div className="flex items-center gap-3 p-4 bg-gray-900 rounded-lg border border-gray-700">
          <Loader2 size={20} className="animate-spin text-emerald-400" />
          <span className="text-gray-300">분석이 진행 중입니다. 잠시 후 자동으로 갱신됩니다...</span>
        </div>
      )}

      {result && !isPending && (
        <>
          {/* 위험도 요약 */}
          <div className={`p-6 rounded-lg border ${RISK_BG[level]}`}>
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                {level === "CLEAN" || level === "LOW"
                  ? <ShieldCheck size={32} className={RISK_COLORS[level]} />
                  : <ShieldAlert size={32} className={RISK_COLORS[level]} />
                }
                <div>
                  <p className={`text-3xl font-bold ${RISK_COLORS[level]}`}>
                    {result.riskScore ?? "—"} <span className="text-lg">/ 100</span>
                  </p>
                  <p className={`text-sm font-medium ${RISK_COLORS[level]}`}>
                    {level} · {result.malwareType}
                  </p>
                </div>
              </div>
            </div>
            {result.aiSummary && (
              <p className="mt-4 text-gray-300 text-sm leading-relaxed border-t border-white/10 pt-4">
                🤖 {result.aiSummary}
              </p>
            )}
          </div>

          {/* MITRE ATT&CK */}
          {result.mitreAttackIds?.length > 0 && (
            <Section title="MITRE ATT&CK 매핑" icon={<Activity size={16} />}>
              <div className="flex flex-wrap gap-2">
                {result.mitreAttackIds.map((id) => (
                  <a
                    key={id}
                    href={`https://attack.mitre.org/techniques/${id.replace(".", "/")}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="px-3 py-1 bg-purple-900/50 border border-purple-700 text-purple-300 text-xs rounded hover:bg-purple-800/50 transition-colors"
                  >
                    {id}
                  </a>
                ))}
              </div>
            </Section>
          )}

          {/* 정적 분석 */}
          {result.staticAnalysis && (
            <Section title="정적 분석" icon={<FileCode size={16} />}>
              <div className="grid grid-cols-2 gap-4 text-sm">
                <Info label="파일 크기"  value={`${(result.staticAnalysis.file_size / 1024).toFixed(1)} KB`} />
                <Info label="PE 파일"    value={result.staticAnalysis.is_pe    ? "✓" : "✗"} />
                <Info label="패킹 여부"  value={result.staticAnalysis.is_packed ? "⚠ 패킹됨" : "정상"} />
                <Info label="의심 API"   value={`${result.staticAnalysis.suspicious_imports.length}개`} />
              </div>
              {result.staticAnalysis.suspicious_imports.length > 0 && (
                <div className="mt-4">
                  <p className="text-xs text-gray-500 mb-2">의심 Import 함수</p>
                  <div className="flex flex-wrap gap-1">
                    {result.staticAnalysis.suspicious_imports.map((api) => (
                      <span key={api} className="px-2 py-0.5 bg-red-900/40 text-red-300 text-xs rounded">
                        {api}
                      </span>
                    ))}
                  </div>
                </div>
              )}
            </Section>
          )}

          {/* 네트워크 로그 */}
          {result.networkLogs?.length > 0 && (
            <Section title="네트워크 행위" icon={<Network size={16} />}>
              <div className="space-y-2">
                {result.networkLogs.map((n, i) => (
                  <div key={i} className={`flex items-center justify-between p-2 rounded text-sm ${
                    n.isMalicious ? "bg-red-900/20" : "bg-gray-800"
                  }`}>
                    <span className="text-gray-300">{n.domain || n.ip}</span>
                    <span className="text-gray-500 text-xs">{n.protocol}</span>
                    {n.isMalicious && <span className="text-red-400 text-xs">악성</span>}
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

function Section({ title, icon, children }: {
  title: string; icon: React.ReactNode; children: React.ReactNode;
}) {
  return (
    <div className="p-5 bg-gray-900 rounded-lg border border-gray-800">
      <h2 className="flex items-center gap-2 text-sm font-semibold text-gray-300 mb-4">
        {icon} {title}
      </h2>
      {children}
    </div>
  );
}

function Info({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <p className="text-xs text-gray-500">{label}</p>
      <p className="text-gray-200">{value}</p>
    </div>
  );
}
