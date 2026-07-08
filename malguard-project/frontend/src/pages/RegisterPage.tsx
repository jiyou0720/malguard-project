import React, { useState } from "react";
import { useNavigate, Link } from "react-router-dom";
import { Shield, Loader2 } from "lucide-react";
import { register } from "../api";

export default function RegisterPage() {
  const navigate = useNavigate();
  const [form,    setForm]    = useState({ email: "", password: "", username: "" });
  const [error,   setError]   = useState("");
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError("");
    try {
      const res = await register(form.email, form.password, form.username);
      localStorage.setItem("token", res.data.token);
      navigate("/");
    } catch (err: any) {
      setError(err.response?.data?.message ?? "회원가입 중 오류가 발생했습니다.");
    } finally {
      setLoading(false);
    }
  };

  const set = (key: keyof typeof form) =>
    (e: React.ChangeEvent<HTMLInputElement>) =>
      setForm((prev) => ({ ...prev, [key]: e.target.value }));

  return (
    <div className="min-h-screen bg-gray-950 flex items-center justify-center font-mono">
      <div className="w-full max-w-sm p-8 bg-gray-900 border border-gray-800 rounded-xl">
        <div className="flex items-center gap-2 mb-8">
          <Shield size={28} className="text-emerald-400" />
          <span className="text-xl font-bold text-emerald-400 tracking-wider">MalGuard</span>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          {[
            { key: "username", placeholder: "이름", type: "text" },
            { key: "email",    placeholder: "이메일", type: "email" },
            { key: "password", placeholder: "비밀번호 (8자 이상)", type: "password" },
          ].map(({ key, placeholder, type }) => (
            <input
              key={key}
              type={type}
              placeholder={placeholder}
              value={form[key as keyof typeof form]}
              onChange={set(key as keyof typeof form)}
              className="w-full px-4 py-2.5 bg-gray-800 border border-gray-700 rounded-lg text-gray-200 text-sm placeholder-gray-600 focus:outline-none focus:border-emerald-500"
              required
            />
          ))}
          {error && <p className="text-red-400 text-xs">{error}</p>}
          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 bg-emerald-600 hover:bg-emerald-500 disabled:bg-gray-700 text-white rounded-lg text-sm font-medium transition-colors flex items-center justify-center gap-2"
          >
            {loading ? <Loader2 size={16} className="animate-spin" /> : null}
            계정 만들기
          </button>
        </form>

        <p className="mt-6 text-center text-gray-600 text-xs">
          이미 계정이 있으신가요?{" "}
          <Link to="/login" className="text-emerald-500 hover:text-emerald-400">
            로그인
          </Link>
        </p>
      </div>
    </div>
  );
}
