"""
virustotal.py

파일 SHA256을 VirusTotal API로 조회합니다.
API 키 없으면 None 반환 (분석은 계속 진행).

흐름:
  1. SHA256으로 기존 리포트 조회 (무료 API)
  2. 없으면 파일 직접 업로드 후 분석 요청
  3. 결과를 표준화된 dict로 반환
"""

import os
import time
import requests

VT_API_KEY = os.environ.get("VIRUSTOTAL_API_KEY", "")
VT_BASE    = "https://www.virustotal.com/api/v3"


def check_virustotal(sha256: str, file_path: str = None) -> dict | None:
    """
    VirusTotal 조회 결과 반환.
    API 키 없으면 None.
    """
    if not VT_API_KEY:
        return None

    # 1단계: SHA256으로 기존 분석 조회
    result = _lookup_by_hash(sha256)
    if result:
        return result

    # 2단계: 새 파일이면 업로드 후 조회
    if file_path and os.path.exists(file_path):
        analysis_id = _upload_file(file_path)
        if analysis_id:
            time.sleep(15)   # 분석 대기
            result = _lookup_by_hash(sha256)
            if result:
                return result

    return None


def _lookup_by_hash(sha256: str) -> dict | None:
    """SHA256으로 VirusTotal 리포트 조회"""
    try:
        resp = requests.get(
            f"{VT_BASE}/files/{sha256}",
            headers={"x-apikey": VT_API_KEY},
            timeout=15,
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        return _parse_vt_response(resp.json())
    except Exception as e:
        print(f"[VT] 해시 조회 실패: {e}")
        return None


def _upload_file(file_path: str) -> str | None:
    """파일을 VirusTotal에 업로드하고 analysis_id 반환"""
    try:
        file_size = os.path.getsize(file_path)

        # 32MB 초과 시 대용량 업로드 URL 사용
        if file_size > 32 * 1024 * 1024:
            url_resp = requests.get(
                f"{VT_BASE}/files/upload_url",
                headers={"x-apikey": VT_API_KEY},
                timeout=10,
            )
            upload_url = url_resp.json().get("data")
        else:
            upload_url = f"{VT_BASE}/files"

        with open(file_path, "rb") as f:
            resp = requests.post(
                upload_url,
                headers={"x-apikey": VT_API_KEY},
                files={"file": f},
                timeout=60,
            )
        resp.raise_for_status()
        analysis_id = resp.json().get("data", {}).get("id")
        print(f"[VT] 파일 업로드 완료: analysis_id={analysis_id}")
        return analysis_id

    except Exception as e:
        print(f"[VT] 파일 업로드 실패: {e}")
        return None


def _parse_vt_response(data: dict) -> dict:
    """VirusTotal API 응답을 표준화된 형태로 변환"""
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})

    malicious  = stats.get("malicious",  0)
    suspicious = stats.get("suspicious", 0)
    undetected = stats.get("undetected", 0)
    total      = malicious + suspicious + undetected + stats.get("harmless", 0)

    # 탐지한 엔진 목록 (상위 10개)
    engines = attrs.get("last_analysis_results", {})
    detections = [
        {
            "engine":   name,
            "category": info.get("category"),
            "result":   info.get("result"),
        }
        for name, info in engines.items()
        if info.get("category") in ("malicious", "suspicious")
    ][:10]

    # 알려진 악성코드 이름
    popular_threat = attrs.get("popular_threat_classification", {})
    threat_label   = popular_threat.get("suggested_threat_label", "")

    return {
        "malicious":    malicious,
        "suspicious":   suspicious,
        "undetected":   undetected,
        "total_engines": total,
        "detection_rate": round(malicious / total * 100, 1) if total > 0 else 0,
        "threat_label":  threat_label,
        "detections":    detections,
        "reputation":    attrs.get("reputation", 0),
        "first_seen":    attrs.get("first_submission_date"),
        "last_seen":     attrs.get("last_analysis_date"),
        "tags":          attrs.get("tags", []),
    }
