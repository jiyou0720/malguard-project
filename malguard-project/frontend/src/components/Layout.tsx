import { Outlet, NavLink, useNavigate } from "react-router-dom";
import { Shield, Upload, History, LayoutDashboard, LogOut } from "lucide-react";

export default function Layout() {
  const navigate = useNavigate();

  const logout = () => {
    localStorage.removeItem("token");
    navigate("/login");
  };

  const navItems = [
    { to: "/",        icon: <LayoutDashboard size={18} />, label: "대시보드" },
    { to: "/upload",  icon: <Upload size={18} />,          label: "파일 분석" },
    { to: "/history", icon: <History size={18} />,         label: "분석 이력" },
  ];

  return (
    <div className="flex h-screen bg-gray-950 text-gray-100 font-mono">
      {/* 사이드바 */}
      <aside className="w-56 bg-gray-900 border-r border-gray-800 flex flex-col">
        <div className="p-5 flex items-center gap-2 border-b border-gray-800">
          <Shield size={22} className="text-emerald-400" />
          <span className="text-lg font-bold tracking-wider text-emerald-400">MalGuard</span>
        </div>
        <nav className="flex-1 p-3 space-y-1">
          {navItems.map(({ to, icon, label }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) =>
                `flex items-center gap-3 px-3 py-2 rounded text-sm transition-colors ${
                  isActive
                    ? "bg-emerald-500/20 text-emerald-400"
                    : "text-gray-400 hover:bg-gray-800 hover:text-gray-200"
                }`
              }
            >
              {icon}
              {label}
            </NavLink>
          ))}
        </nav>
        <button
          onClick={logout}
          className="m-3 flex items-center gap-2 px-3 py-2 text-sm text-gray-500 hover:text-red-400 hover:bg-gray-800 rounded transition-colors"
        >
          <LogOut size={16} />
          로그아웃
        </button>
      </aside>

      {/* 메인 콘텐츠 */}
      <main className="flex-1 overflow-y-auto">
        <Outlet />
      </main>
    </div>
  );
}
