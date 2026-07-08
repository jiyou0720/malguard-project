"""
dynamic_analyzer.py

Docker 기반 격리 환경에서 파일을 실행하고
프로세스 생성 / 파일 변경 / 네트워크 접속 행위를 수집합니다.

현재 구현: 시뮬레이션 모드 (실제 Docker 실행 없이 파일 속성 기반으로 행위 추론)
향후:      Docker-in-Docker + strace / procmon 연동으로 교체
"""

import os
import time
import random
import hashlib
from analyzers.static_analyzer import SUSPICIOUS_APIS

# 행위별 기본 위험 가중치 (Spring BehaviorLog.riskWeight 와 동기화)
RISK_WEIGHTS = {
    "PROCESS_CREATE":       10,
    "FILE_CREATE":           5,
    "FILE_DELETE":           8,
    "FILE_MODIFY":           5,
    "REGISTRY_CREATE":      15,
    "REGISTRY_MODIFY":      25,
    "PRIVILEGE_ESCALATION": 30,
    "API_CALL":             10,
    "AUTORUN_REGISTER":     20,
}


class DynamicAnalyzer:
    """
    sandbox_mode:
      'simulate'  - 정적 분석 결과를 토대로 행위를 시뮬레이션 (기본값)
      'docker'    - 실제 Docker 컨테이너에서 실행 (추후 구현)
    """

    def __init__(self, file_path: str, static_result: dict, sandbox_mode: str = "simulate"):
        self.file_path    = file_path
        self.static       = static_result
        self.mode         = sandbox_mode
        self.behavior_logs: list[dict] = []
        self.network_logs:  list[dict] = []

    def analyze(self) -> tuple[list[dict], list[dict]]:
        if self.mode == "docker":
            return self._run_docker_sandbox()
        return self._simulate()

    # ──────────────────────────────────────────────────────────
    # 시뮬레이션 모드: 정적 분석 결과 기반 행위 추론
    # ──────────────────────────────────────────────────────────
    def _simulate(self) -> tuple[list[dict], list[dict]]:
        imports = set(self.static.get("suspicious_imports", []))
        strings = " ".join(self.static.get("suspicious_strings", [])).lower()

        # 프로세스 생성
        if "CreateProcess" in imports or "WinExec" in imports or "ShellExecute" in imports:
            self._add_behavior("PROCESS_CREATE",
                               "cmd.exe /c [악성 명령어] 실행 시도", "PROCESS_CREATE")

        # 파일 생성 / 수정
        if "WriteFile" in imports or "CreateFile" in imports:
            self._add_behavior("FILE_CREATE",
                               "%TEMP%\\drop.exe 생성", "FILE_CREATE")
            if "ransom" in strings or "encrypt" in strings:
                self._add_behavior("FILE_MODIFY",
                                   "다수의 사용자 파일 확장자 변경 (암호화 의심)", "FILE_MODIFY")

        # 레지스트리 자동실행 등록
        if "RegSetValueEx" in imports or "autorun" in strings or "run" in strings:
            self._add_behavior("REGISTRY_MODIFY",
                               "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run 수정",
                               "REGISTRY_MODIFY")
            self._add_behavior("AUTORUN_REGISTER",
                               "시스템 시작 시 자동 실행 등록", "AUTORUN_REGISTER")

        # 권한 상승
        if "OpenProcess" in imports or "VirtualAllocEx" in imports:
            self._add_behavior("PRIVILEGE_ESCALATION",
                               "SeDebugPrivilege 권한 획득 시도", "PRIVILEGE_ESCALATION")

        # API 호출 로깅
        for api in list(imports)[:5]:
            self._add_behavior("API_CALL", f"{api} 호출 탐지", "API_CALL")

        # 네트워크 행위
        self._simulate_network(imports, strings)

        return self.behavior_logs, self.network_logs

    def _simulate_network(self, imports: set, strings: str):
        # HTTP/HTTPS 통신
        if "InternetOpenUrl" in imports or "HttpSendRequest" in imports:
            self._add_network("185.220.101.47", None, "HTTP", 80, False)

        # DNS 조회 (의심 도메인)
        if ".onion" in strings or "bitcoin" in strings:
            self._add_network(None, "malicious-c2.onion", "DNS", 53, True)
        elif "InternetOpenUrl" in imports:
            self._add_network(None, "update-service.net", "HTTPS", 443, False)

        # 외부 IP 직접 접속 (IP 패턴 문자열 있을 때)
        import re
        ips = re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',
                         " ".join(self.static.get("suspicious_strings", [])))
        for ip in ips[:3]:
            if not ip.startswith(("127.", "192.168.", "10.", "172.")):
                self._add_network(ip, None, "TCP", 4444, True)

    # ──────────────────────────────────────────────────────────
    # Docker 실행 모드 (향후 구현)
    # ──────────────────────────────────────────────────────────
    def _run_docker_sandbox(self) -> tuple[list[dict], list[dict]]:
        """
        TODO: Docker-in-Docker 기반 실제 Sandbox 구현
        
        구현 계획:
        1. docker.from_env() 로 클라이언트 연결
        2. 격리 이미지(Windows/Wine 환경) 컨테이너 생성
           - 네트워크: 격리된 브리지 네트워크 사용
           - 볼륨: 파일만 마운트
        3. 컨테이너 내부에서 파일 실행
        4. strace / Sysmon 로그 수집 (30초 타임아웃)
        5. 컨테이너 강제 종료 후 로그 파싱
        6. 결과를 behavior_logs / network_logs 형태로 변환
        
        예시 코드 (미완성):
        
        import docker
        client = docker.from_env()
        container = client.containers.run(
            image="malguard-sandbox:latest",
            command=f"wine {os.path.basename(self.file_path)}",
            volumes={self.file_path: {"bind": f"/sandbox/{os.path.basename(self.file_path)}", "mode": "ro"}},
            network_mode="malguard-sandbox-net",
            mem_limit="256m",
            cpu_period=100000,
            cpu_quota=50000,
            detach=True,
            remove=False,
        )
        time.sleep(30)   # 실행 대기
        logs = container.logs().decode()
        container.stop()
        container.remove()
        # logs 파싱 ...
        """
        # 현재는 시뮬레이션으로 폴백
        print("[INFO] Docker Sandbox 미구현 - 시뮬레이션 모드로 폴백")
        return self._simulate()

    # ──────────────────────────────────────────────────────────
    # 헬퍼
    # ──────────────────────────────────────────────────────────
    def _add_behavior(self, action_type: str, detail: str, weight_key: str):
        self.behavior_logs.append({
            "action_type": action_type,
            "detail":      detail,
            "risk_weight": RISK_WEIGHTS.get(weight_key, 5),
            "timestamp":   time.strftime("%Y-%m-%dT%H:%M:%S"),
        })

    def _add_network(self, ip, domain, protocol, port, is_malicious):
        self.network_logs.append({
            "ip":           ip,
            "domain":       domain,
            "protocol":     protocol,
            "port":         port,
            "is_malicious": is_malicious,
        })
