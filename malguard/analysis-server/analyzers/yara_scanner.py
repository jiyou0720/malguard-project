"""
yara_scanner.py

YARA Rule로 파일을 스캔하여 알려진 악성 패턴을 탐지합니다.
yara-python 설치 안 된 환경에서는 내장 패턴 매칭으로 폴백합니다.
"""

import os
import re

# YARA 설치 여부 확인
try:
    import yara
    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False
    print("[WARN] yara-python 미설치 → 내장 패턴 매칭 사용")

RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "yara_rules")

# ── 내장 YARA 룰 (yara-python 없을 때도 동작) ───────────────
BUILTIN_RULES = {
    "Ransomware_FileEncryption": {
        "strings": [b"CryptEncrypt", b"CryptAcquireContext", b".locked", b"YOUR_FILES", b"README_DECRYPT"],
        "description": "랜섬웨어 파일 암호화 패턴",
        "severity": "HIGH",
        "tags": ["ransomware", "encryption"],
    },
    "Ransomware_WallpaperChange": {
        "strings": [b"SystemParametersInfo", b"SPI_SETDESKWALLPAPER", b"ransom", b"bitcoin"],
        "description": "랜섬웨어 배경화면 변경 패턴",
        "severity": "HIGH",
        "tags": ["ransomware"],
    },
    "Trojan_ProcessInjection": {
        "strings": [b"VirtualAllocEx", b"WriteProcessMemory", b"CreateRemoteThread"],
        "description": "프로세스 인젝션 기법 탐지",
        "severity": "HIGH",
        "tags": ["trojan", "injection"],
    },
    "Spyware_Keylogger": {
        "strings": [b"SetWindowsHookEx", b"GetAsyncKeyState", b"keylog", b"WH_KEYBOARD"],
        "description": "키로거 패턴 탐지",
        "severity": "MEDIUM",
        "tags": ["spyware", "keylogger"],
    },
    "Backdoor_NetworkConnect": {
        "strings": [b"WSAStartup", b"connect", b"recv", b"send", b"bind"],
        "description": "백도어 네트워크 통신 패턴",
        "severity": "MEDIUM",
        "tags": ["backdoor", "network"],
    },
    "Persistence_AutoRun": {
        "strings": [b"CurrentVersion\\Run", b"HKEY_LOCAL_MACHINE", b"RegSetValueEx", b"autorun.inf"],
        "description": "자동 실행 등록 패턴",
        "severity": "MEDIUM",
        "tags": ["persistence", "registry"],
    },
    "Evasion_AntiDebug": {
        "strings": [b"IsDebuggerPresent", b"CheckRemoteDebuggerPresent", b"NtQueryInformationProcess"],
        "description": "안티 디버깅 기법 탐지",
        "severity": "MEDIUM",
        "tags": ["evasion", "anti-debug"],
    },
    "Downloader_HTTP": {
        "strings": [b"InternetOpen", b"InternetOpenUrl", b"HttpSendRequest", b"URLDownloadToFile"],
        "description": "HTTP 다운로더 패턴",
        "severity": "MEDIUM",
        "tags": ["downloader", "http"],
    },
    "Worm_SelfReplication": {
        "strings": [b"GetLogicalDrives", b"CopyFile", b"FindFirstFile", b"autorun.inf"],
        "description": "웜 자가 복제 패턴",
        "severity": "HIGH",
        "tags": ["worm", "replication"],
    },
    "UAC_Bypass": {
        "strings": [b"fodhelper", b"eventvwr", b"ComputerDefaults", b"ShellExecute", b"runas"],
        "description": "UAC 우회 기법 탐지",
        "severity": "HIGH",
        "tags": ["privilege-escalation", "uac-bypass"],
    },
    "PowerShell_Obfuscation": {
        "strings": [b"powershell", b"-EncodedCommand", b"-enc ", b"IEX", b"Invoke-Expression",
                    b"FromBase64String"],
        "description": "PowerShell 난독화 패턴",
        "severity": "MEDIUM",
        "tags": ["execution", "powershell"],
    },
    "Mimikatz_Credential": {
        "strings": [b"mimikatz", b"sekurlsa", b"lsadump", b"wdigest", b"kerberos::list"],
        "description": "자격증명 덤프 도구(Mimikatz) 패턴",
        "severity": "HIGH",
        "tags": ["credential-access", "mimikatz"],
    },
}

# 룰별 MITRE ATT&CK 매핑
RULE_TO_MITRE = {
    "Ransomware_FileEncryption":   ["T1486"],
    "Ransomware_WallpaperChange":  ["T1486", "T1491"],
    "Trojan_ProcessInjection":     ["T1055"],
    "Spyware_Keylogger":           ["T1056.001"],
    "Backdoor_NetworkConnect":     ["T1071"],
    "Persistence_AutoRun":         ["T1547.001"],
    "Evasion_AntiDebug":           ["T1622"],
    "Downloader_HTTP":             ["T1105"],
    "Worm_SelfReplication":        ["T1091"],
    "UAC_Bypass":                  ["T1548.002"],
    "PowerShell_Obfuscation":      ["T1059.001", "T1027"],
    "Mimikatz_Credential":         ["T1003.001"],
}


class YaraScanner:
    def __init__(self, file_path: str):
        self.file_path = file_path
        self._compiled = None
        if YARA_AVAILABLE and os.path.exists(RULES_DIR):
            self._compiled = self._compile_rules()

    def scan(self) -> dict:
        """
        YARA 스캔 결과 반환.
        {
          "matches": [{"rule": ..., "description": ..., "severity": ..., "tags": [...], "mitre": [...]}],
          "matched_count": int,
          "severity_max": str,
          "mitre_from_yara": [str],
        }
        """
        matches = []

        if YARA_AVAILABLE and self._compiled:
            matches = self._scan_with_yara()
        else:
            matches = self._scan_builtin()

        mitre = []
        for m in matches:
            mitre.extend(RULE_TO_MITRE.get(m["rule"], []))

        severity_order = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0}
        max_sev = max((m["severity"] for m in matches), key=lambda s: severity_order.get(s, 0), default="NONE")

        return {
            "matches":       matches,
            "matched_count": len(matches),
            "severity_max":  max_sev,
            "mitre_from_yara": list(set(mitre)),
        }

    def _scan_with_yara(self) -> list[dict]:
        """yara-python으로 실제 룰 파일 스캔"""
        results = []
        try:
            matches = self._compiled.match(self.file_path)
            for m in matches:
                results.append({
                    "rule":        m.rule,
                    "description": m.meta.get("description", ""),
                    "severity":    m.meta.get("severity", "MEDIUM"),
                    "tags":        list(m.tags),
                    "mitre":       RULE_TO_MITRE.get(m.rule, []),
                })
        except Exception as e:
            print(f"[YARA] 스캔 오류: {e}")
        return results

    def _scan_builtin(self) -> list[dict]:
        """내장 바이트 패턴으로 스캔 (폴백)"""
        try:
            with open(self.file_path, "rb") as f:
                content = f.read()
        except Exception:
            return []

        results = []
        for rule_name, rule in BUILTIN_RULES.items():
            matched_strings = [s for s in rule["strings"] if s in content]
            # 3개 이상 패턴 매칭 시 해당 룰 탐지로 간주
            threshold = max(1, len(rule["strings"]) // 3)
            if len(matched_strings) >= threshold:
                results.append({
                    "rule":        rule_name,
                    "description": rule["description"],
                    "severity":    rule["severity"],
                    "tags":        rule["tags"],
                    "mitre":       RULE_TO_MITRE.get(rule_name, []),
                    "matched_strings": [s.decode("latin-1") for s in matched_strings],
                })

        return results

    def _compile_rules(self):
        """yara_rules/ 디렉토리의 .yar 파일 컴파일"""
        try:
            rule_files = {}
            for fname in os.listdir(RULES_DIR):
                if fname.endswith((".yar", ".yara")):
                    rule_files[fname] = os.path.join(RULES_DIR, fname)
            if rule_files:
                return yara.compile(filepaths=rule_files)
        except Exception as e:
            print(f"[YARA] 룰 컴파일 실패: {e}")
        return None
