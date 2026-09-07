"""
monitor.py - Sandbox 내부에서 파일을 분석하고 행위를 기록하는 스크립트
실제 악성코드 실행 대신 파일 속성/패턴 기반으로 행위를 추론합니다.
(Linux에서 Windows PE를 직접 실행하려면 Wine 필요)
"""
import sys
import os
import re
import json
import time

REPORT_PATH = "/sandbox/report.json"

SUSPICIOUS_APIS = [
    "CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory",
    "SetWindowsHookEx", "RegSetValueEx", "InternetOpenUrl",
    "HttpSendRequest", "WinExec", "ShellExecute", "CryptEncrypt",
    "CreateProcess", "OpenProcess",
]

SUSPICIOUS_STRINGS = [
    (r"cmd\.exe",           "PROCESS_CREATE", "cmd.exe 실행 시도"),
    (r"powershell",         "PROCESS_CREATE", "PowerShell 실행 시도"),
    (r"CurrentVersion\\Run","AUTORUN_REGISTER","레지스트리 자동실행 등록"),
    (r"bitcoin|ransom",     "FILE_MODIFY",    "랜섬웨어 관련 문자열 탐지"),
    (r"keylog|GetAsyncKeyState", "API_CALL",  "키로거 API 탐지"),
    (r"\.onion",            "API_CALL",       "Tor 도메인 통신 시도"),
]

NET_PATTERNS = [
    (r"https?://([^\s/\"']+)", "HTTP"),
    (r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)", "TCP"),
]

def analyze_file(path: str) -> dict:
    report = {"behavior": [], "network": []}
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")

    try:
        with open(path, "rb") as f:
            content = f.read()
        text = content.decode("latin-1", errors="ignore")

    except Exception as e:
        print(f"[ERROR] 파일 읽기 실패: {e}")
        return report

    # ── API 탐지 ────────────────────────────────────────────
    found_apis = [api for api in SUSPICIOUS_APIS if api in text]
    for api in found_apis:
        report["behavior"].append({
            "type":      "API_CALL",
            "detail":    f"Import 함수 탐지: {api}",
            "timestamp": ts,
        })
        print(f"MALGUARD_BEHAVIOR: API_CALL | {api}")

    # ── 문자열 패턴 탐지 ─────────────────────────────────────
    for pattern, action, detail in SUSPICIOUS_STRINGS:
        if re.search(pattern, text, re.IGNORECASE):
            report["behavior"].append({
                "type":      action,
                "detail":    detail,
                "timestamp": ts,
            })
            print(f"MALGUARD_BEHAVIOR: {action} | {detail}")

    # ── 네트워크 패턴 탐지 ───────────────────────────────────
    for pattern, proto in NET_PATTERNS:
        for m in re.finditer(pattern, text, re.IGNORECASE):
            host = m.group(1)
            port = int(m.group(2)) if len(m.groups()) > 1 else (443 if proto == "HTTPS" else 80)
            is_malicious = port in (4444, 1337, 31337, 6666, 9999)
            if not host.startswith(("127.", "0.", "192.168.", "10.")):
                report["network"].append({
                    "ip":        host if re.match(r'\d+\.\d+\.\d+\.\d+', host) else None,
                    "domain":    host if not re.match(r'\d+\.\d+\.\d+\.\d+', host) else None,
                    "protocol":  proto,
                    "port":      port,
                    "malicious": is_malicious,
                })
                print(f"MALGUARD_DNS: {host}")

    # ── 패킹 탐지 (섹션 엔트로피) ────────────────────────────
    if _is_high_entropy(content):
        report["behavior"].append({
            "type":      "FILE_MODIFY",
            "detail":    "높은 엔트로피 탐지 - 패킹 또는 암호화된 페이로드 의심",
            "timestamp": ts,
        })
        print("MALGUARD_BEHAVIOR: FILE_MODIFY | 패킹 탐지")

    return report


def _is_high_entropy(data: bytes) -> bool:
    """Shannon 엔트로피 7.2 이상 = 패킹/암호화 의심"""
    import math
    if len(data) < 256:
        return False
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    entropy = 0.0
    for f in freq:
        if f > 0:
            p = f / len(data)
            entropy -= p * math.log2(p)
    return entropy > 7.2


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("[ERROR] 사용법: python3 monitor.py <file_path>")
        sys.exit(1)

    file_path = sys.argv[1]
    print(f"[INFO] 파일 모니터링 시작: {file_path}")

    result = analyze_file(file_path)

    # 결과 저장
    with open(REPORT_PATH, "w") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)

    print(f"[INFO] 보고서 저장 완료: {REPORT_PATH}")
    print(f"[INFO] 행위: {len(result['behavior'])}건, 네트워크: {len(result['network'])}건")
