import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Loader2 } from "lucide-react";
import { getHistory } from "../api";
import { HistoryItem } from "../types";

export default function HistoryPage() {
  const navigate = useNavigate();
  const [items,   setItems]   = useState<HistoryItem[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    getHistory()
      .then((res) => setItems(res.data))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return (
    <div className="p-8 flex items-center gap-2 text-gray-400">
      <Loader2 size={18} className="animate-spin" /> 불러오는 중...
    </div>
  );

  return (
    <div className="p-8">
      <h1 className="text-2xl font-bold text-gray-100 mb-6">분석 이력</h1>

      {items.length === 0 ? (
        <p className="text-gray-500 text-sm">분석 이력이 없습니다.</p>
      ) : (
        <div className="bg-gray-900 border border-gray-800 rounded-lg overflow-hidden">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-gray-600 border-b border-gray-800">
                {["파일명", "SHA256", "위험도", "유형", "상태", "날짜"].map((h) => (
                  <th key={h} className="px-4 py-3">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr
                  key={item.sampleId}
                  onClick={() => navigate(`/result/${item.sampleId}`)}
                  className="border-b border-gray-800/50 hover:bg-gray-800 cursor-pointer transition-colors"
                >
                  <td className="px-4 py-3 text-gray-300 max-w-[180px] truncate">{item.filename}</td>
                  <td className="px-4 py-3 text-gray-600 text-xs font-mono">
                    {item.sha256.slice(0, 16)}...
                  </td>
                  <td className="px-4 py-3">
                    <span className={`text-xs ${
                      item.riskLevel === "HIGH"   ? "text-red-400" :
                      item.riskLevel === "MEDIUM" ? "text-orange-400" :
                      item.riskLevel === "LOW"    ? "text-yellow-400" :
                      item.riskLevel === "CLEAN"  ? "text-emerald-400" : "text-gray-400"
                    }`}>
                      {item.riskScore ?? "—"} ({item.riskLevel ?? "—"})
                    </span>
                  </td>
                  <td className="px-4 py-3 text-gray-400 text-xs">{item.malwareType ?? "—"}</td>
                  <td className="px-4 py-3">
                    <span className={`text-xs px-2 py-0.5 rounded ${
                      item.status === "COMPLETED" ? "bg-emerald-900/50 text-emerald-400" :
                      item.status === "FAILED"    ? "bg-red-900/50 text-red-400" :
                                                    "bg-gray-700 text-gray-400"
                    }`}>
                      {item.status ?? "—"}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-gray-600 text-xs">
                    {new Date(item.uploadTime).toLocaleString("ko-KR")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
