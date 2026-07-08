# API/행위 → MITRE ATT&CK 기법 매핑 테이블
API_TO_MITRE = {
    "CreateRemoteThread":   "T1055",   # Process Injection
    "VirtualAllocEx":       "T1055",
    "WriteProcessMemory":   "T1055",
    "SetWindowsHookEx":     "T1056.001",  # Keylogging
    "RegSetValueEx":        "T1547.001",  # Registry Run Keys
    "InternetOpenUrl":      "T1071.001",  # Web Protocols
    "HttpSendRequest":      "T1071.001",
    "CryptEncrypt":         "T1486",   # Data Encrypted for Impact (Ransomware)
    "WinExec":              "T1059",   # Command and Scripting Interpreter
    "ShellExecute":         "T1059",
}

STRING_TO_MITRE = {
    "autorun":              "T1547.001",
    "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run": "T1547.001",
    "powershell":           "T1059.001",
    "cmd.exe":              "T1059.003",
    "ransom":               "T1486",
    ".onion":               "T1090.003",  # Multi-hop Proxy (Tor)
    "bitcoin":              "T1486",
}

BEHAVIOR_TO_MITRE = {
    "PRIVILEGE_ESCALATION": "T1068",
    "AUTORUN_REGISTER":     "T1547.001",
    "PROCESS_CREATE":       "T1059",
    "FILE_DELETE":          "T1485",  # Data Destruction
}


class MitreMapper:
    def __init__(self, static: dict, behavior_logs: list):
        self.static        = static
        self.behavior_logs = behavior_logs

    def map(self) -> list[str]:
        attack_ids = set()

        # API 기반 매핑
        for api in self.static.get("suspicious_imports", []):
            if api in API_TO_MITRE:
                attack_ids.add(API_TO_MITRE[api])

        # 문자열 기반 매핑
        for s in self.static.get("suspicious_strings", []):
            sl = s.lower()
            for keyword, tid in STRING_TO_MITRE.items():
                if keyword.lower() in sl:
                    attack_ids.add(tid)

        # 행위 기반 매핑
        for log in self.behavior_logs:
            action = log.get("action_type", "")
            if action in BEHAVIOR_TO_MITRE:
                attack_ids.add(BEHAVIOR_TO_MITRE[action])

        return sorted(attack_ids)
