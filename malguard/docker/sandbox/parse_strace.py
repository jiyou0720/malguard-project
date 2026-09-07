"""
parse_strace.py - strace 출력을 report.json 형식으로 변환
"""
import sys
import re
import json
import time

def parse(strace_log: str, net_log: str, report_path: str):
    report = {"behavior": [], "network": []}
    ts = time.strftime("%Y-%m-%dT%H:%M:%S")

    # 기존 report.json 로드 (monitor.py가 이미 작성했을 수 있음)
    try:
        with open(report_path) as f:
            report = json.load(f)
    except Exception:
        pass

    # strace 로그 파싱
    if strace_log and __import__("os").path.exists(strace_log):
        with open(strace_log, errors="ignore") as f:
            for line in f:
                _parse_strace_line(line, report, ts)

    with open(report_path, "w") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    print(f"[PARSE] 행위 {len(report['behavior'])}건, 네트워크 {len(report['network'])}건")


def _parse_strace_line(line: str, report: dict, ts: str):
    # execve → 프로세스 생성
    if "execve(" in line:
        m = re.search(r'execve\("([^"]+)"', line)
        path = m.group(1) if m else "unknown"
        if path not in ("/usr/bin/python3", "/bin/sh", "/bin/bash"):
            report["behavior"].append({
                "type": "PROCESS_CREATE",
                "detail": f"프로세스 실행: {path}",
                "timestamp": ts,
            })

    # openat O_WRONLY → 파일 쓰기
    elif re.search(r'openat\(.*O_WRONLY|O_RDWR', line):
        m = re.search(r'openat\([^,]+,\s*"([^"]+)"', line)
        path = m.group(1) if m else "unknown"
        if not any(path.startswith(p) for p in ("/proc", "/sys", "/dev", "/tmp/.X")):
            report["behavior"].append({
                "type": "FILE_CREATE",
                "detail": f"파일 쓰기: {path}",
                "timestamp": ts,
            })

    # unlink → 파일 삭제
    elif "unlink(" in line:
        m = re.search(r'unlink[a-z]*\("([^"]+)"', line)
        path = m.group(1) if m else "unknown"
        report["behavior"].append({
            "type": "FILE_DELETE",
            "detail": f"파일 삭제: {path}",
            "timestamp": ts,
        })

    # connect → 네트워크 연결
    elif "connect(" in line and "AF_INET" in line:
        ip_m   = re.search(r'sin_addr=inet_addr\("([^"]+)"\)', line)
        port_m = re.search(r'sin_port=htons\((\d+)\)', line)
        ip   = ip_m.group(1)       if ip_m   else None
        port = int(port_m.group(1)) if port_m else None
        if ip and not ip.startswith(("127.", "0.")):
            malicious = port in (4444, 1337, 31337, 6666, 9999)
            report["network"].append({
                "ip": ip, "domain": None,
                "protocol": "TCP", "port": port,
                "malicious": malicious,
            })


if __name__ == "__main__":
    parse(
        sys.argv[1] if len(sys.argv) > 1 else None,
        sys.argv[2] if len(sys.argv) > 2 else None,
        sys.argv[3] if len(sys.argv) > 3 else "/sandbox/report.json",
    )
