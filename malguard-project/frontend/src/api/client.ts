import axios from "axios";

const API_BASE = import.meta.env.VITE_API_URL ?? "http://localhost:8080";

const client = axios.create({
  baseURL: API_BASE,
  timeout: 30000,
});

// 요청 인터셉터: JWT 자동 첨부
client.interceptors.request.use((config) => {
  const token = localStorage.getItem("token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

// 응답 인터셉터: 401 시 로그아웃
client.interceptors.response.use(
  (res) => res,
  (err) => {
    if (err.response?.status === 401) {
      localStorage.removeItem("token");
      window.location.href = "/login";
    }
    return Promise.reject(err);
  }
);

export default client;
