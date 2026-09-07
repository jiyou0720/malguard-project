import React, { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { Shield, Upload, AlertTriangle, CheckCircle } from "lucide-react";
import { getHistory } from "../api";
import { HistoryItem } from "../types";

export default function DashboardPage() {
  const navigate = useNavigate();
  const [items, setItems] = useState<HistoryItem[]>([]);

  useEffect(() => {
    getHistory().then((res) => setItems(res.data.slice(0, 5)));
  }, []);

  const total  = items.length;
  const high   = items.filter((i) => i.riskLevel === "HIGH").length;
  const clean  = items.filter((i) => i.riskLevel === "CLEAN").length;

  return (
    <div className="p-8">
      <h1 className="text-2xl font-bold text-gray-100 mb-6">대시보드</h1>

      <div className="grid grid-cols-3 gap-4 mb-8">
        {[
          { label: "총 분석 수",  value: total,  icon: <Shield   size={20} className="text-blue-400" /> },
          { label: "위험 파일",   value: high,   icon: <AlertTriangle size={20} className="text-red-400" /> },
          { label: "안전 파일",   value: clean,  icon: <CheckCircle   size={20} className="text-emerald-400" /> },
        ].map(({ label, value, icon }) => (
          <div key={label} className="p-5 bg-gray-900 border border-gray-800 rounded-lg flex items-center gap-4">
            {icon}
            <div>
              <p className="text-2xl font-bold text-gray-100">{value}</p>
              <p className="text-xs text-gray-500">{label}</p>
            </div>
          </div>
        ))}
      </div>

      <button
        onClick={() => navigate("/upload")}
        className="mb-8 flex items-center gap-2 px-5 py-2.5 bg-emerald-600 hover:bg-emerald-500 text-white rounded-lg text-sm font-medium transition-colors"
      >
        <Upload size={16} /> 파일 분석 시작
      </button>

      {items.length > 0 && (
        <div className="bg-gray-900 border border-gray-800 rounded-lg overflow-hidden">
          <p className="px-5 py-3 text-xs text-gray-500 border-b border-gray-800">최근 분석</p>
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-gray-600 border-b border-gray-800">
                {["파일명", "위험도", "유형", "날짜"].map((h) => (
                  <th key={h} className="px-5 py-2">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {items.map((item) => (
                <tr
                  key={item.sampleId}
                  onClick={() => navigate(`/result/${item.sampleId}`)}
                  className="border-b border-gray-800 hover:bg-gray-800 cursor-pointer transition-colors"
                >
                  <td className="px-5 py-3 text-gray-300 truncate max-w-[200px]">{item.filename}</td>
                  <td className="px-5 py-3">
                    <span className={`text-xs font-medium ${
                      item.riskLevel === "HIGH"   ? "text-red-400" :
                      item.riskLevel === "MEDIUM" ? "text-orange-400" :
                      item.riskLevel === "LOW"    ? "text-yellow-400" :
                      item.riskLevel === "CLEAN"  ? "text-emerald-400" : "text-gray-400"
                    }`}>
                      {item.riskScore ?? "—"} {item.riskLevel}
                    </span>
                  </td>
                  <td className="px-5 py-3 text-gray-400 text-xs">{item.malwareType ?? "—"}</td>
                  <td className="px-5 py-3 text-gray-600 text-xs">
                    {new Date(item.uploadTime).toLocaleDateString("ko-KR")}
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
