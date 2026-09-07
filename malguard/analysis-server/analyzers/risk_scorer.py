"""
risk_scorer.py - Explainable Risk Score (위험도 점수 근거 포함)
"""
from analyzers.static_analyzer import SUSPICIOUS_APIS

# 행위별 가중치 정의
SCORE_RULES = [
    # (조건 함수, 점수, 설명, 카테고리)
    # ── 정적 분석 기반 ──────────────────────────────────────
    ("api_CreateRemoteThread",    30, "CreateRemoteThread: 원격 프로세스 인젝션",    "프로세스 인젝션"),
    ("api_VirtualAllocEx",        25, "VirtualAllocEx: 외부 프로세스 메모리 할당",   "프로세스 인젝션"),
    ("api_WriteProcessMemory",    25, "WriteProcessMemory: 외부 프로세스 메모리 쓰기","프로세스 인젝션"),
    ("api_SetWindowsHookEx",      20, "SetWindowsHookEx: 키보드/마우스 후킹",        "스파이웨어"),
    ("api_CryptEncrypt",          20, "CryptEncrypt: 파일 암호화 API 사용",           "랜섬웨어"),
    ("api_CryptAcquireContext",   15, "CryptAcquireContext: 암호화 컨텍스트 획득",    "랜섬웨어"),
    ("api_RegSetValueEx",         15, "RegSetValueEx: 레지스트리 값 수정",            "지속성"),
    ("api_InternetOpenUrl",       15, "InternetOpenUrl: 외부 URL 접속",               "네트워크"),
    ("api_HttpSendRequest",       15, "HttpSendRequest: HTTP 요청 전송",              "네트워크"),
    ("api_WinExec",               20, "WinExec: 외부 명령 실행",                      "실행"),
    ("api_ShellExecute",          15, "ShellExecute: 쉘 명령 실행",                   "실행"),
    ("api_CreateProcess",         10, "CreateProcess: 프로세스 생성",                  "실행"),
    ("api_OpenProcess",           10, "OpenProcess: 외부 프로세스 접근",               "프로세스"),
    # ── 패킹 ────────────────────────────────────────────────
    ("is_packed",                 15, "패킹/난독화 탐지 (고엔트로피 섹션)",            "난독화"),
    # ── 의심 문자열 기반 ────────────────────────────────────
    ("str_ransom",                10, "랜섬웨어 관련 문자열 탐지 (ransom/encrypt)",    "랜섬웨어"),
    ("str_bitcoin",               10, "암호화폐 관련 문자열 탐지 (bitcoin/monero)",    "랜섬웨어"),
    ("str_keylog",                 8, "키로거 관련 문자열 탐지 (keylog/password)",     "스파이웨어"),
    ("str_onion",                 15, "Tor 도메인 탐지 (.onion)",                      "네트워크"),
    ("str_powershell",             8, "PowerShell 실행 문자열 탐지",                   "실행"),
    # ── YARA 룰 기반 ────────────────────────────────────────
    ("yara_HIGH",                 20, "YARA HIGH 룰 매칭",                             "YARA"),
    ("yara_MEDIUM",               10, "YARA MEDIUM 룰 매칭",                           "YARA"),
    # ── 동적 행위 기반 ──────────────────────────────────────
    ("behavior_PRIVILEGE_ESCALATION", 30, "권한 상승 시도 탐지",                       "권한 상승"),
    ("behavior_AUTORUN_REGISTER",     20, "자동실행 등록 탐지",                        "지속성"),
    ("behavior_REGISTRY_MODIFY",      25, "레지스트리 수정 탐지",                      "지속성"),
    ("behavior_FILE_DELETE",           8, "파일 대량 삭제 탐지",                       "파괴"),
    # ── 네트워크 기반 ───────────────────────────────────────
    ("network_malicious",             20, "악성 IP/도메인 통신 탐지",                  "네트워크"),
    ("network_suspicious_port",       10, "의심 포트 통신 탐지 (4444, 1337 등)",       "네트워크"),
    # ── VirusTotal 기반 ─────────────────────────────────────
    ("vt_malicious_high",             30, "VirusTotal 10개 이상 엔진 탐지",            "VirusTotal"),
    ("vt_malicious_medium",           15, "VirusTotal 1~9개 엔진 탐지",               "VirusTotal"),
    # ── IOC 기반 ────────────────────────────────────────────
    ("ioc_malicious",                 10, "악성 IOC 탐지 (Tor/의심포트/자동실행)",     "IOC"),
]

SUSPICIOUS_PORTS = {4444, 1337, 31337, 6666, 9999, 8888, 3333}


class RiskScorer:
    def __init__(self, static: dict, behavior_logs: list, network_logs: list,
                 yara_result: dict = None, vt_result: dict = None, ioc_result: dict = None):
        self.static        = static
        self.behavior_logs = behavior_logs
        self.network_logs  = network_logs
        self.yara          = yara_result   or {}
        self.vt            = vt_result     or {}
        self.ioc           = ioc_result    or {}

    def score(self) -> tuple[int, str, list[dict]]:
        """
        반환: (risk_score, malware_type, score_breakdown)
        score_breakdown: 점수 근거 목록 [{label, score, category}]
        """
        total     = 0
        breakdown = []
        flags     = set()

        imports = set(self.static.get("suspicious_imports", []))
        strings = " ".join(self.static.get("suspicious_strings", [])).lower()
        behaviors = {b["action_type"] for b in self.behavior_logs}
        yara_matches = self.yara.get("matches", [])
        vt_malicious = self.vt.get("malicious", 0) if self.vt else 0
        malicious_iocs = self.ioc.get("malicious_iocs", []) if self.ioc else []

        def add(label: str, pts: int, category: str, flag: str = None):
            nonlocal total
            total += pts
            breakdown.append({"label": label, "score": pts, "category": category})
            if flag:
                flags.add(flag)

        # ── API 기반 ────────────────────────────────────────
        for api in imports:
            weight = SUSPICIOUS_APIS.get(api, 0)
            if weight > 0:
                label = next((r[2] for r in SCORE_RULES if r[0] == f"api_{api}"), f"{api} 호출")
                category = next((r[3] for r in SCORE_RULES if r[0] == f"api_{api}"), "API")
                add(label, weight, category)

                if api in ("CryptEncrypt", "CryptAcquireContext"):
                    flags.add("ransomware")
                if api in ("SetWindowsHookEx", "GetAsyncKeyState"):
                    flags.add("spyware")
                if api in ("CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory"):
                    flags.add("trojan")
                if api in ("InternetOpenUrl", "HttpSendRequest"):
                    flags.add("network")

        # ── 패킹 ────────────────────────────────────────────
        if self.static.get("is_packed"):
            add("패킹/난독화 탐지 (고엔트로피 섹션)", 15, "난독화")

        # ── 문자열 기반 ─────────────────────────────────────
        str_checks = [
            ("ransom" in strings or "encrypt" in strings, "str_ransom",   "ransomware"),
            ("bitcoin" in strings or "monero" in strings, "str_bitcoin",   "ransomware"),
            ("keylog"  in strings or "password" in strings,"str_keylog",   "spyware"),
            (".onion"  in strings,                         "str_onion",    "backdoor"),
            ("powershell" in strings,                      "str_powershell", None),
        ]
        for cond, rule_key, flag in str_checks:
            if cond:
                r = next((r for r in SCORE_RULES if r[0] == rule_key), None)
                if r:
                    add(r[2], r[1], r[3])
                    if flag:
                        flags.add(flag)

        # ── YARA 기반 ───────────────────────────────────────
        yara_high   = [m for m in yara_matches if m.get("severity") == "HIGH"]
        yara_medium = [m for m in yara_matches if m.get("severity") == "MEDIUM"]
        if yara_high:
            add(f"YARA HIGH 룰 매칭: {', '.join(m['rule'] for m in yara_high[:3])}", 20, "YARA")
        if yara_medium:
            add(f"YARA MEDIUM 룰 매칭: {', '.join(m['rule'] for m in yara_medium[:3])}", 10, "YARA")

        # ── 동적 행위 기반 ───────────────────────────────────
        behavior_checks = [
            ("PRIVILEGE_ESCALATION", "trojan"),
            ("AUTORUN_REGISTER",     "persistence"),
            ("REGISTRY_MODIFY",      "persistence"),
            ("FILE_DELETE",           None),
        ]
        for action, flag in behavior_checks:
            if action in behaviors:
                r = next((r for r in SCORE_RULES if r[0] == f"behavior_{action}"), None)
                if r:
                    add(r[2], r[1], r[3])
                    if flag:
                        flags.add(flag)

        # ── 네트워크 기반 ────────────────────────────────────
        for net in self.network_logs:
            if net.get("is_malicious"):
                add("악성 IP/도메인 통신 탐지", 20, "네트워크")
                flags.add("backdoor")
                break
        for net in self.network_logs:
            port = net.get("port")
            if port and port in SUSPICIOUS_PORTS:
                add(f"의심 포트 통신 탐지 (포트 {port})", 10, "네트워크")
                break

        # ── VirusTotal 기반 ──────────────────────────────────
        if self.vt:
            if vt_malicious >= 10:
                add(f"VirusTotal {vt_malicious}개 엔진 탐지", 30, "VirusTotal")
                flags.add("trojan")
            elif vt_malicious >= 1:
                add(f"VirusTotal {vt_malicious}개 엔진 탐지", 15, "VirusTotal")

        # ── IOC 기반 ─────────────────────────────────────────
        if malicious_iocs:
            add(f"악성 IOC {len(malicious_iocs)}건 탐지", 10, "IOC")

        total = min(total, 100)
        malware_type = self._determine_type(total, flags)

        # 점수 높은 순 정렬
        breakdown.sort(key=lambda x: x["score"], reverse=True)

        return total, malware_type, breakdown

    def _determine_type(self, score: int, flags: set) -> str:
        if score < 10:
            return "CLEAN"
        if "ransomware" in flags:
            return "RANSOMWARE"
        if "spyware" in flags:
            return "SPYWARE"
        if "backdoor" in flags:
            return "BACKDOOR"
        if "trojan" in flags:
            return "TROJAN"
        if score >= 30:
            return "TROJAN"
        return "UNKNOWN"
