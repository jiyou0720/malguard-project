from analyzers.static_analyzer import SUSPICIOUS_APIS


class RiskScorer:
    def __init__(self, static: dict, behavior_logs: list, network_logs: list):
        self.static        = static
        self.behavior_logs = behavior_logs
        self.network_logs  = network_logs

    def score(self) -> tuple[int, str]:
        """위험도 점수(0~100)와 악성코드 유형 반환"""
        total = 0
        flags = set()

        # ── 정적 분석 점수 ────────────────────────────────
        suspicious_imports = self.static.get("suspicious_imports", [])
        for api in suspicious_imports:
            weight = SUSPICIOUS_APIS.get(api, 0)
            total += weight
            if api in ("CryptEncrypt", "CryptAcquireContext"):
                flags.add("ransomware")
            if api in ("SetWindowsHookEx",):
                flags.add("spyware")
            if api in ("CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory"):
                flags.add("trojan")

        if self.static.get("is_packed"):
            total += 15
            flags.add("packed")

        suspicious_strings = self.static.get("suspicious_strings", [])
        for s in suspicious_strings:
            sl = s.lower()
            if "ransom" in sl or "encrypt" in sl or "bitcoin" in sl:
                total += 10
                flags.add("ransomware")
            if "keylog" in sl or "password" in sl:
                total += 8
                flags.add("spyware")
            if ".onion" in sl:
                total += 15
                flags.add("backdoor")

        # ── 행위 분석 점수 ────────────────────────────────
        for log in self.behavior_logs:
            action = log.get("action_type", "")
            weight = log.get("risk_weight", 0)
            total += weight
            if action == "PRIVILEGE_ESCALATION":
                flags.add("trojan")
            if action == "AUTORUN_REGISTER":
                flags.add("persistence")

        # ── 네트워크 분석 점수 ────────────────────────────
        for net in self.network_logs:
            if net.get("is_malicious"):
                total += 20
                flags.add("backdoor")
            if net.get("protocol") in ("HTTP", "HTTPS"):
                total += 5

        # ── 악성코드 유형 결정 ─────────────────────────────
        total = min(total, 100)
        malware_type = self._determine_type(total, flags)

        return total, malware_type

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
