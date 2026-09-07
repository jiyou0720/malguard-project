"""
dynamic_analyzer.py

Docker 기반 격리 Sandbox에서 파일을 실행하고
프로세스 생성 / 파일 변경 / 네트워크 접속 행위를 수집합니다.

sandbox_mode:
  'simulate' - 정적 분석 기반 시뮬레이션 (Docker 없이 동작)
  'docker'   - 실제 Docker 컨테이너 격리 실행
"""

import os
import re
import time
import json
import tarfile
import tempfile
import io
from analyzers.static_analyzer import SUSPICIOUS_APIS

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

# Sandbox 격리 이미지 이름 (docker/sandbox/Dockerfile 로 빌드)
SANDBOX_IMAGE = os.environ.get("SANDBOX_IMAGE", "malguard-sandbox:latest")
SANDBOX_TIMEOUT = int(os.environ.get("SANDBOX_TIMEOUT", "30"))   # 실행 제한 시간(초)
SANDBOX_NETWORK = os.environ.get("SANDBOX_NETWORK", "malguard-sandbox-net")


class DynamicAnalyzer:
    def __init__(self, file_path: str, static_result: dict,
                 sandbox_mode: str = None):
        self.file_path = file_path
        self.static    = static_result
        # 환경변수로 모드 제어 가능 (docker-compose에서 SANDBOX_MODE=docker 설정)
        self.mode = sandbox_mode or os.environ.get("SANDBOX_MODE", "simulate")
        self.behavior_logs: list[dict] = []
        self.network_logs:  list[dict] = []

    def analyze(self) -> tuple[list[dict], list[dict]]:
        if self.mode == "docker":
            return self._run_docker_sandbox()
        return self._simulate()

    # ──────────────────────────────────────────────────────────
    # Docker Sandbox 실제 실행
    # ──────────────────────────────────────────────────────────
    def _run_docker_sandbox(self) -> tuple[list[dict], list[dict]]:
        try:
            import docker
            client = docker.from_env(timeout=10)
        except Exception as e:
            print(f"[WARN] Docker 연결 실패 → 시뮬레이션 모드로 폴백: {e}")
            return self._simulate()

        # Sandbox 이미지 존재 확인 - 없으면 빌드
        self._ensure_sandbox_image(client)

        # 격리 네트워크 생성 (없으면)
        self._ensure_sandbox_network(client)

        filename = os.path.basename(self.file_path)
        container = None

        try:
            print(f"[INFO] Sandbox 컨테이너 시작: {filename}")

            # 컨테이너 생성 (실행 안 함)
            container = client.containers.create(
                image=SANDBOX_IMAGE,
                command=f"/sandbox/run.sh /samples/{filename}",
                volumes={
                    self.file_path: {
                        "bind": f"/samples/{filename}",
                        "mode": "ro",   # 읽기 전용 마운트
                    }
                },
                network=SANDBOX_NETWORK,
                mem_limit="256m",
                cpu_period=100000,
                cpu_quota=50000,          # CPU 50% 제한
                pids_limit=64,            # 프로세스 수 제한
                read_only=False,          # 컨테이너 내부 쓰기 허용 (행위 기록용)
                security_opt=["no-new-privileges"],
                cap_drop=["ALL"],         # 모든 권한 제거
                cap_add=["SYS_PTRACE"],   # strace 허용만
                remove=False,
            )

            container.start()
            print(f"[INFO] 컨테이너 실행 중... ({SANDBOX_TIMEOUT}초 대기)")
            time.sleep(SANDBOX_TIMEOUT)

        except Exception as e:
            print(f"[ERROR] 컨테이너 실행 오류: {e}")
            if container:
                try:
                    container.stop(timeout=3)
                except Exception:
                    pass
            return self._simulate()

        try:
            # 컨테이너 강제 종료
            container.stop(timeout=5)

            # 로그 수집 (strace + 커스텀 모니터 출력)
            raw_logs = container.logs(stdout=True, stderr=True).decode("utf-8", errors="ignore")
            print(f"[INFO] 컨테이너 로그 수집 완료 ({len(raw_logs)} bytes)")

            # /sandbox/report.json 파일 추출 (있으면)
            report = self._extract_report(container)

            # 로그 파싱
            self._parse_sandbox_logs(raw_logs, report)

        except Exception as e:
            print(f"[ERROR] 로그 수집 오류: {e}")

        finally:
            try:
                container.remove(force=True)
                print("[INFO] 컨테이너 정리 완료")
            except Exception:
                pass

        # 파싱 결과가 없으면 시뮬레이션 보완
        if not self.behavior_logs and not self.network_logs:
            print("[WARN] Sandbox 결과 없음 → 시뮬레이션으로 보완")
            return self._simulate()

        return self.behavior_logs, self.network_logs

    def _ensure_sandbox_image(self, client):
        """Sandbox 이미지 없으면 자동 빌드"""
        try:
            client.images.get(SANDBOX_IMAGE)
            print(f"[INFO] Sandbox 이미지 존재: {SANDBOX_IMAGE}")
        except Exception:
            sandbox_dir = os.path.join(
                os.path.dirname(__file__), "..", "..", "docker", "sandbox"
            )
            if os.path.exists(sandbox_dir):
                print(f"[INFO] Sandbox 이미지 빌드 중...")
                client.images.build(path=sandbox_dir, tag=SANDBOX_IMAGE)
                print(f"[INFO] Sandbox 이미지 빌드 완료")
            else:
                print(f"[WARN] Sandbox Dockerfile 없음: {sandbox_dir}")

    def _ensure_sandbox_network(self, client):
        """격리 네트워크 없으면 생성 (외부 인터넷 차단)"""
        try:
            client.networks.get(SANDBOX_NETWORK)
        except Exception:
            client.networks.create(
                SANDBOX_NETWORK,
                driver="bridge",
                internal=True,   # 외부 인터넷 차단
                options={"com.docker.network.bridge.enable_icc": "false"},
            )
            print(f"[INFO] 격리 네트워크 생성: {SANDBOX_NETWORK}")

    def _extract_report(self, container) -> dict:
        """컨테이너 내부 /sandbox/report.json 추출"""
        try:
            bits, _ = container.get_archive("/sandbox/report.json")
            buf = io.BytesIO(b"".join(bits))
            with tarfile.open(fileobj=buf) as tar:
                member = tar.getmember("report.json")
                f = tar.extractfile(member)
                return json.loads(f.read().decode())
        except Exception:
            return {}

    def _parse_sandbox_logs(self, raw_logs: str, report: dict):
        """
        Sandbox 컨테이너 출력 파싱.
        report.json 우선 사용, 없으면 raw_logs에서 정규식으로 추출.
        """
        ts = time.strftime("%Y-%m-%dT%H:%M:%S")

        # ── report.json 기반 (구조화된 데이터) ────────────────
        if report:
            for entry in report.get("behavior", []):
                action = entry.get("type", "").upper()
                if action in RISK_WEIGHTS:
                    self._add_behavior(action, entry.get("detail", ""), action, ts)

            for net in report.get("network", []):
                self._add_network(
                    net.get("ip"),
                    net.get("domain"),
                    net.get("protocol", "TCP"),
                    net.get("port"),
                    net.get("malicious", False),
                    ts,
                )
            return

        # ── raw_logs 정규식 파싱 (strace 출력 등) ─────────────
        lines = raw_logs.splitlines()

        for line in lines:
            # execve → 프로세스 생성
            if "execve(" in line:
                m = re.search(r'execve\("([^"]+)"', line)
                detail = m.group(1) if m else "execve 호출"
                self._add_behavior("PROCESS_CREATE", f"프로세스 실행: {detail}", "PROCESS_CREATE", ts)

            # openat/open → 파일 접근
            elif "openat(" in line and "O_WRONLY" in line or "O_RDWR" in line:
                m = re.search(r'openat\([^,]+,\s*"([^"]+)"', line)
                detail = m.group(1) if m else "파일 쓰기"
                if not detail.startswith(("/proc", "/sys", "/dev")):
                    self._add_behavior("FILE_CREATE", f"파일 쓰기: {detail}", "FILE_CREATE", ts)

            # unlink → 파일 삭제
            elif "unlink(" in line:
                m = re.search(r'unlink\("([^"]+)"', line)
                detail = m.group(1) if m else "파일 삭제"
                self._add_behavior("FILE_DELETE", f"파일 삭제: {detail}", "FILE_DELETE", ts)

            # connect → 네트워크 연결
            elif "connect(" in line:
                ip_m = re.search(r'sin_addr=inet_addr\("([^"]+)"\)', line)
                port_m = re.search(r'sin_port=htons\((\d+)\)', line)
                ip   = ip_m.group(1)   if ip_m   else None
                port = int(port_m.group(1)) if port_m else None
                if ip and not ip.startswith(("127.", "0.")):
                    malicious = port in (4444, 1337, 31337, 6666, 9999)
                    self._add_network(ip, None, "TCP", port, malicious, ts)

            # DNS
            elif "MALGUARD_DNS:" in line:
                m = re.search(r'MALGUARD_DNS:(\S+)', line)
                if m:
                    self._add_network(None, m.group(1), "DNS", 53, False, ts)

    # ──────────────────────────────────────────────────────────
    # 시뮬레이션 모드
    # ──────────────────────────────────────────────────────────
    def _simulate(self) -> tuple[list[dict], list[dict]]:
        imports = set(self.static.get("suspicious_imports", []))
        strings = " ".join(self.static.get("suspicious_strings", [])).lower()
        ts = time.strftime("%Y-%m-%dT%H:%M:%S")

        if "CreateProcess" in imports or "WinExec" in imports or "ShellExecute" in imports:
            self._add_behavior("PROCESS_CREATE",
                               "cmd.exe /c 악성 명령어 실행 시도", "PROCESS_CREATE", ts)

        if "WriteFile" in imports or "CreateFile" in imports:
            self._add_behavior("FILE_CREATE", "%TEMP%\\drop.exe 생성", "FILE_CREATE", ts)
            if "ransom" in strings or "encrypt" in strings:
                self._add_behavior("FILE_MODIFY",
                                   "다수 사용자 파일 확장자 변경 감지 (암호화 의심)",
                                   "FILE_MODIFY", ts)

        if "RegSetValueEx" in imports or "autorun" in strings:
            self._add_behavior("REGISTRY_MODIFY",
                               "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run 수정",
                               "REGISTRY_MODIFY", ts)
            self._add_behavior("AUTORUN_REGISTER",
                               "시스템 시작 시 자동 실행 등록", "AUTORUN_REGISTER", ts)

        if "OpenProcess" in imports or "VirtualAllocEx" in imports:
            self._add_behavior("PRIVILEGE_ESCALATION",
                               "SeDebugPrivilege 권한 획득 시도", "PRIVILEGE_ESCALATION", ts)

        for api in list(imports)[:5]:
            self._add_behavior("API_CALL", f"{api} 호출 탐지", "API_CALL", ts)

        self._simulate_network(imports, strings, ts)
        return self.behavior_logs, self.network_logs

    def _simulate_network(self, imports, strings, ts):
        if "InternetOpenUrl" in imports or "HttpSendRequest" in imports:
            self._add_network("185.220.101.47", None, "HTTP", 80, False, ts)
        if ".onion" in strings or "bitcoin" in strings:
            self._add_network(None, "malicious-c2.onion", "DNS", 53, True, ts)
        elif "InternetOpenUrl" in imports:
            self._add_network(None, "update-service.net", "HTTPS", 443, False, ts)

        ips = re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}',
                         " ".join(self.static.get("suspicious_strings", [])))
        for ip in ips[:3]:
            if not ip.startswith(("127.", "192.168.", "10.", "172.")):
                self._add_network(ip, None, "TCP", 4444, True, ts)

    # ──────────────────────────────────────────────────────────
    # 헬퍼
    # ──────────────────────────────────────────────────────────
    def _add_behavior(self, action_type, detail, weight_key, ts):
        self.behavior_logs.append({
            "action_type": action_type,
            "detail":      detail,
            "risk_weight": RISK_WEIGHTS.get(weight_key, 5),
            "timestamp":   ts,
        })

    def _add_network(self, ip, domain, protocol, port, is_malicious, ts):
        self.network_logs.append({
            "ip":           ip,
            "domain":       domain,
            "protocol":     protocol,
            "port":         port,
            "is_malicious": is_malicious,
            "timestamp":    ts,
        })
