import React from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import LoginPage    from "./pages/LoginPage";
import RegisterPage from "./pages/RegisterPage";
import DashboardPage from "./pages/DashboardPage";
import UploadPage   from "./pages/UploadPage";
import ResultPage   from "./pages/ResultPage";
import HistoryPage  from "./pages/HistoryPage";
import Layout       from "./components/Layout";

function PrivateRoute({ children }: { children: React.ReactNode }) {
  const token = localStorage.getItem("token");
  return token ? <>{children}</> : <Navigate to="/login" replace />;
}

export default function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login"    element={<LoginPage />} />
        <Route path="/register" element={<RegisterPage />} />
        <Route path="/" element={
          <PrivateRoute>
            <Layout />
          </PrivateRoute>
        }>
          <Route index                    element={<DashboardPage />} />
          <Route path="upload"            element={<UploadPage />} />
          <Route path="result/:sampleId"  element={<ResultPage />} />
          <Route path="history"           element={<HistoryPage />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}
