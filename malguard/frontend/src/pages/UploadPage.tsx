import React, { useState, useCallback } from "react";
import { useNavigate } from "react-router-dom";
import { Upload, FileWarning, CheckCircle, Loader2 } from "lucide-react";
import { uploadFile } from "../api";

const ALLOWED_EXT = ["exe", "dll", "bat", "ps1", "zip"];

export default function UploadPage() {
  const navigate = useNavigate();
  const [file,     setFile]     = useState<File | null>(null);
  const [dragging, setDragging] = useState(false);
  const [loading,  setLoading]  = useState(false);
  const [error,    setError]    = useState("");

  const validateFile = (f: File) => {
    const ext = f.name.split(".").pop()?.toLowerCase() ?? "";
    if (!ALLOWED_EXT.includes(ext)) {
      setError(`지원하지 않는 파일 형식입니다. (허용: ${ALLOWED_EXT.join(", ")})`);
      return false;
    }
    if (f.size > 50 * 1024 * 1024) {
      setError("파일 크기는 50MB 이하여야 합니다.");
      return false;
    }
    setError("");
    return true;
  };

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const f = e.dataTransfer.files[0];
    if (f && validateFile(f)) setFile(f);
  }, []);

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    if (f && validateFile(f)) setFile(f);
  };

  const handleSubmit = async () => {
    if (!file) return;
    setLoading(true);
    try {
      const res = await uploadFile(file);
      navigate(`/result/${res.data.sampleId}`);
    } catch (e: any) {
      setError(e.response?.data?.error ?? "업로드 중 오류가 발생했습니다.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="p-8 max-w-2xl">
      <h1 className="text-2xl font-bold text-gray-100 mb-1">파일 분석</h1>
      <p className="text-gray-500 text-sm mb-8">
        의심 파일을 업로드하면 격리된 Sandbox 환경에서 분석합니다.
      </p>

      {/* 드롭존 */}
      <div
        onDrop={handleDrop}
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        className={`border-2 border-dashed rounded-lg p-12 text-center cursor-pointer transition-colors ${
          dragging
            ? "border-emerald-400 bg-emerald-500/10"
            : file
            ? "border-emerald-600 bg-emerald-900/10"
            : "border-gray-700 hover:border-gray-500"
        }`}
        onClick={() => document.getElementById("fileInput")?.click()}
      >
        <input
          id="fileInput"
          type="file"
          className="hidden"
          accept=".exe,.dll,.bat,.ps1,.zip"
          onChange={handleChange}
        />
        {file ? (
          <div className="flex flex-col items-center gap-2">
            <CheckCircle size={36} className="text-emerald-400" />
            <p className="text-emerald-400 font-medium">{file.name}</p>
            <p className="text-gray-500 text-sm">{(file.size / 1024).toFixed(1)} KB</p>
          </div>
        ) : (
          <div className="flex flex-col items-center gap-2">
            <Upload size={36} className="text-gray-500" />
            <p className="text-gray-400">파일을 드래그하거나 클릭하여 선택</p>
            <p className="text-gray-600 text-xs">{ALLOWED_EXT.join(", ")} · 최대 50MB</p>
          </div>
        )}
      </div>

      {error && (
        <div className="mt-3 flex items-center gap-2 text-red-400 text-sm">
          <FileWarning size={15} />
          {error}
        </div>
      )}

      <button
        onClick={handleSubmit}
        disabled={!file || loading}
        className="mt-6 w-full py-3 bg-emerald-600 hover:bg-emerald-500 disabled:bg-gray-700 disabled:text-gray-500 text-white rounded-lg font-medium transition-colors flex items-center justify-center gap-2"
      >
        {loading ? (
          <><Loader2 size={18} className="animate-spin" /> 분석 중...</>
        ) : (
          <><Upload size={18} /> 분석 시작</>
        )}
      </button>

      <div className="mt-8 p-4 bg-gray-900 rounded-lg border border-gray-800">
        <p className="text-xs text-gray-500 leading-relaxed">
          ⚠️ 업로드된 파일은 격리된 Docker 환경에서만 실행되며, 분석 목적으로만 사용됩니다.
          실제 악성 파일을 업로드하기 전 반드시 해당 파일을 격리된 환경에 보관하세요.
        </p>
      </div>
    </div>
  );
}
