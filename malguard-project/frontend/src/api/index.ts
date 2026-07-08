import client from "./client";

// ── 인증 ─────────────────────────────────────
export const register = (email: string, password: string, username: string) =>
  client.post("/api/auth/register", { email, password, username });

export const login = (email: string, password: string) =>
  client.post("/api/auth/login", { email, password });

// ── 파일 업로드 & 분석 ──────────────────────────
export const uploadFile = (file: File) => {
  const form = new FormData();
  form.append("file", file);
  return client.post("/api/samples/upload", form, {
    headers: { "Content-Type": "multipart/form-data" },
  });
};

export const getAnalysis = (sampleId: number) =>
  client.get(`/api/samples/${sampleId}/analysis`);

export const getHistory = () =>
  client.get("/api/samples/history");

export const downloadReport = (sampleId: number) =>
  client.get(`/api/samples/${sampleId}/report`, { responseType: "blob" });
