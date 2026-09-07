from flask import Flask, request, jsonify
from flask_cors import CORS
import threading
import os

from analyzers.static_analyzer  import StaticAnalyzer
from analyzers.dynamic_analyzer import DynamicAnalyzer
from analyzers.yara_scanner     import YaraScanner
from analyzers.ioc_extractor    import IocExtractor
from analyzers.virustotal       import check_virustotal
from analyzers.risk_scorer      import RiskScorer
from analyzers.mitre_mapper     import MitreMapper
from ai_summary                 import generate_ai_summary

app = Flask(__name__)
CORS(app)

UPLOAD_DIR          = os.environ.get("UPLOAD_DIR", "./uploads")
SPRING_CALLBACK_URL = os.environ.get(
    "SPRING_CALLBACK_URL", "http://backend:8080/internal/analysis/callback"
)


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok"})


@app.route("/analyze", methods=["POST"])
def analyze():
    data        = request.json
    analysis_id = data["analysis_id"]
    filename    = data["filename"]
    sha256      = data["sha256"]

    file_path = os.path.join(UPLOAD_DIR, filename)
    if not os.path.exists(file_path):
        return jsonify({"error": "파일을 찾을 수 없습니다."}), 404

    thread = threading.Thread(
        target=run_analysis,
        args=(analysis_id, file_path, sha256),
        daemon=True
    )
    thread.start()
    return jsonify({"message": "분석 시작됨", "analysis_id": analysis_id})


def run_analysis(analysis_id: int, file_path: str, sha256: str):
    import requests as req
    result = {}

    try:
        # 1. 정적 분석
        print(f"[{analysis_id}] ① 정적 분석...")
        static = StaticAnalyzer(file_path).analyze()
        result["static_analysis"] = static

        # 2. YARA 스캔
        print(f"[{analysis_id}] ② YARA 스캔...")
        yara_result = YaraScanner(file_path).scan()
        result["yara_result"] = yara_result

        # 3. IOC 추출
        print(f"[{analysis_id}] ③ IOC 추출...")
        ioc_result = IocExtractor(file_path).extract()
        result["ioc_result"] = ioc_result

        # 4. VirusTotal 조회 (API 키 있을 때만)
        print(f"[{analysis_id}] ④ VirusTotal 조회...")
        vt_result = check_virustotal(sha256, file_path)
        result["vt_result"] = vt_result

        # 5. 동적 분석
        print(f"[{analysis_id}] ⑤ 동적 분석 (mode={os.environ.get('SANDBOX_MODE','simulate')})...")
        behavior_logs, network_logs = DynamicAnalyzer(file_path, static).analyze()
        result["behavior_logs"] = behavior_logs
        result["network_logs"]  = network_logs

        # 6. 위험도 점수 (근거 포함)
        print(f"[{analysis_id}] ⑥ 위험도 산출...")
        risk_score, malware_type, score_breakdown = RiskScorer(
            static, behavior_logs, network_logs,
            yara_result=yara_result,
            vt_result=vt_result,
            ioc_result=ioc_result,
        ).score()
        result["risk_score"]      = risk_score
        result["malware_type"]    = malware_type
        result["score_breakdown"] = score_breakdown

        # 7. MITRE ATT&CK 매핑 (YARA 결과 포함)
        print(f"[{analysis_id}] ⑦ MITRE ATT&CK 매핑...")
        mitre_ids = MitreMapper(static, behavior_logs).map()
        mitre_ids += yara_result.get("mitre_from_yara", [])
        result["mitre_attack_ids"] = list(set(mitre_ids))

        # 8. AI 요약
        print(f"[{analysis_id}] ⑧ AI 요약 생성...")
        result["ai_summary"] = generate_ai_summary(result)

        # 9. Spring Boot 콜백
        req.post(
            SPRING_CALLBACK_URL,
            params={"analysisId": analysis_id},
            json=result,
            timeout=15
        )
        print(f"[{analysis_id}] ✓ 분석 완료 (score={risk_score}, type={malware_type})")

    except Exception as e:
        import traceback; traceback.print_exc()
        try:
            req.post(
                SPRING_CALLBACK_URL,
                params={"analysisId": analysis_id},
                json={
                    "risk_score": 0, "malware_type": "UNKNOWN",
                    "ai_summary": f"분석 오류: {str(e)}",
                    "behavior_logs": [], "network_logs": [],
                    "mitre_attack_ids": [], "score_breakdown": [],
                    "yara_result": {}, "ioc_result": {}, "vt_result": None,
                },
                timeout=10
            )
        except Exception:
            pass


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
