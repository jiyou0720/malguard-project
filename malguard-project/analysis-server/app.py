from flask import Flask, request, jsonify
from flask_cors import CORS
import threading
import os

from analyzers.static_analyzer import StaticAnalyzer
from analyzers.dynamic_analyzer import DynamicAnalyzer
from analyzers.risk_scorer import RiskScorer
from analyzers.mitre_mapper import MitreMapper

app = Flask(__name__)
CORS(app)

UPLOAD_DIR = os.environ.get("UPLOAD_DIR", "./uploads")
SPRING_CALLBACK_URL = os.environ.get(
    "SPRING_CALLBACK_URL",
    "http://backend:8080/internal/analysis/callback"
)


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


@app.route("/analyze", methods=["POST"])
def analyze():
    """Spring Boot에서 분석 요청을 받아 비동기로 분석 시작"""
    data = request.json
    analysis_id = data["analysis_id"]
    filename     = data["filename"]
    sha256       = data["sha256"]

    file_path = os.path.join(UPLOAD_DIR, filename)
    if not os.path.exists(file_path):
        return jsonify({"error": "파일을 찾을 수 없습니다."}), 404

    # 비동기 분석 시작
    thread = threading.Thread(
        target=run_analysis,
        args=(analysis_id, file_path, sha256),
        daemon=True
    )
    thread.start()

    return jsonify({"message": "분석 시작됨", "analysis_id": analysis_id})


def run_analysis(analysis_id: int, file_path: str, sha256: str):
    """실제 분석 수행 후 Spring Boot에 콜백"""
    import requests as req

    try:
        result = {}

        # 1. 정적 분석
        static = StaticAnalyzer(file_path).analyze()
        result["static_analysis"] = static

        # 2. 동적 분석 (Docker Sandbox - 현재 시뮬레이션 모드)
        behavior_logs, network_logs = DynamicAnalyzer(file_path, static).analyze()
        result["behavior_logs"] = behavior_logs
        result["network_logs"]  = network_logs

        # 3. 위험도 점수 산출
        risk_score, malware_type = RiskScorer(static, behavior_logs, network_logs).score()
        result["risk_score"]  = risk_score
        result["malware_type"] = malware_type

        # 4. MITRE ATT&CK 매핑
        result["mitre_attack_ids"] = MitreMapper(static, behavior_logs).map()

        # 5. AI 요약 (간단한 규칙 기반 요약; 추후 LLM 연동)
        result["ai_summary"] = generate_summary(result)

        # 6. 결과를 Spring Boot에 전달
        req.post(
            SPRING_CALLBACK_URL,
            params={"analysisId": analysis_id},
            json=result,
            timeout=10
        )

    except Exception as e:
        print(f"[ERROR] 분석 실패 analysis_id={analysis_id}: {e}")
        req.post(
            SPRING_CALLBACK_URL,
            params={"analysisId": analysis_id},
            json={"risk_score": 0, "malware_type": "UNKNOWN", "ai_summary": f"분석 오류: {str(e)}"},
            timeout=10
        )


def generate_summary(result: dict) -> str:
    """분석 결과 기반 간단한 요약 생성"""
    risk   = result.get("risk_score", 0)
    mtype  = result.get("malware_type", "UNKNOWN")
    static = result.get("static_analysis", {})
    imports = static.get("suspicious_imports", [])

    parts = []
    if mtype != "CLEAN" and mtype != "UNKNOWN":
        parts.append(f"{mtype} 계열 악성코드로 추정됩니다.")

    if imports:
        parts.append(f"의심스러운 API 호출({', '.join(imports[:3])})이 탐지되었습니다.")

    if risk >= 75:
        parts.append("즉각적인 격리 및 정밀 분석이 권고됩니다.")
    elif risk >= 40:
        parts.append("주의 수준의 위험도가 확인됩니다. 추가 검토가 필요합니다.")
    else:
        parts.append("낮은 위험도로 판단되나 주의가 필요합니다.")

    return " ".join(parts) if parts else "분석이 완료되었습니다."


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
