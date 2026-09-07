"""
ioc_extractor.py

파일 바이너리 + 분석 결과에서 IOC(침해 지표)를 자동 추출합니다.

추출 항목:
  - IP 주소
  - 도메인
  - URL
  - 이메일
  - 파일 경로 (의심)
  - 레지스트리 키
  - Mutex
  - 해시값 (MD5/SHA256 패턴)
"""

import re
import os

# ── 정규식 패턴 ────────────────────────────────────────────────
PATTERNS = {
    "ip": re.compile(
        r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b'
    ),
    "domain": re.compile(
        r'\b(?:[a-zA-Z0-9\-]+\.)+(?:com|net|org|io|ru|cn|top|xyz|onion|tk|cc|pw|su|biz|info|club)\b',
        re.IGNORECASE
    ),
    "url": re.compile(
        r'https?://[^\s\'"<>\x00-\x1f]{5,200}',
        re.IGNORECASE
    ),
    "email": re.compile(
        r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+',
        re.IGNORECASE
    ),
    "file_path": re.compile(
        r'(?:[A-Za-z]:\\|%(?:TEMP|APPDATA|WINDIR|SYSTEMROOT|USERPROFILE)%)[\\\/][^\s\'"<>\x00-\x1f]{3,100}',
        re.IGNORECASE
    ),
    "registry": re.compile(
        r'(?:HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKLM|HKCU)\\[^\s\'"<>\x00-\x1f]{5,150}',
        re.IGNORECASE
    ),
    "mutex": re.compile(
        r'(?:CreateMutex|OpenMutex)\s*\([^)]{0,100}"([^"]{3,50})"',
        re.IGNORECASE
    ),
    "md5": re.compile(r'\b[a-fA-F0-9]{32}\b'),
    "sha256": re.compile(r'\b[a-fA-F0-9]{64}\b'),
}

# 제외할 IP (사설망, 루프백)
PRIVATE_IP_PATTERNS = re.compile(
    r'^(?:127\.|0\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|255\.)'
)

# 제외할 도메인 (시스템/일반)
WHITELIST_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com",
    "google.com", "apple.com", "localhost",
}


class IocExtractor:
    def __init__(self, file_path: str):
        self.file_path = file_path
        self._text = ""
        self._load_file()

    def _load_file(self):
        try:
            with open(self.file_path, "rb") as f:
                raw = f.read()
            # Latin-1로 읽어서 printable ASCII 문자열만 추출
            self._text = raw.decode("latin-1", errors="ignore")
        except Exception as e:
            print(f"[IOC] 파일 읽기 실패: {e}")

    def extract(self) -> dict:
        """전체 IOC 추출 및 분류"""
        if not self._text:
            return self._empty()

        iocs = {
            "ip":        self._extract_ips(),
            "domain":    self._extract_domains(),
            "url":       self._extract_urls(),
            "email":     self._extract_emails(),
            "file_path": self._extract_file_paths(),
            "registry":  self._extract_registry(),
            "mutex":     self._extract_mutex(),
            "hash":      self._extract_hashes(),
        }

        # 총 IOC 개수 및 위험 IOC 목록
        total = sum(len(v) for v in iocs.values())
        malicious_iocs = self._flag_malicious(iocs)

        return {
            "iocs":          iocs,
            "total_count":   total,
            "malicious_iocs": malicious_iocs,
        }

    def _extract_ips(self) -> list[str]:
        found = PATTERNS["ip"].findall(self._text)
        return list({ip for ip in found if not PRIVATE_IP_PATTERNS.match(ip)})[:20]

    def _extract_domains(self) -> list[str]:
        found = PATTERNS["domain"].findall(self._text)
        return list({d.lower() for d in found
                     if d.lower() not in WHITELIST_DOMAINS
                     and len(d) > 4})[:20]

    def _extract_urls(self) -> list[str]:
        found = PATTERNS["url"].findall(self._text)
        return list(set(found))[:15]

    def _extract_emails(self) -> list[str]:
        found = PATTERNS["email"].findall(self._text)
        return list({e.lower() for e in found
                     if not e.endswith((".png", ".jpg", ".dll", ".exe"))})[:10]

    def _extract_file_paths(self) -> list[str]:
        found = PATTERNS["file_path"].findall(self._text)
        return list(set(found))[:15]

    def _extract_registry(self) -> list[str]:
        found = PATTERNS["registry"].findall(self._text)
        return list(set(found))[:15]

    def _extract_mutex(self) -> list[str]:
        found = PATTERNS["mutex"].findall(self._text)
        return list(set(found))[:10]

    def _extract_hashes(self) -> dict:
        md5_found    = list(set(PATTERNS["md5"].findall(self._text)))[:5]
        sha256_found = list(set(PATTERNS["sha256"].findall(self._text)))[:5]
        return {"md5": md5_found, "sha256": sha256_found}

    def _flag_malicious(self, iocs: dict) -> list[dict]:
        """의심도 높은 IOC에 태그 추가"""
        malicious = []

        # .onion 도메인
        for d in iocs.get("domain", []):
            if d.endswith(".onion"):
                malicious.append({"type": "domain", "value": d, "reason": "Tor 숨김 서비스"})

        # 알려진 악성 포트 패턴 IP
        for url in iocs.get("url", []):
            if any(port in url for port in [":4444", ":1337", ":31337", ":6666", ":9999"]):
                malicious.append({"type": "url", "value": url, "reason": "의심 포트 사용"})

        # 자동실행 레지스트리
        for reg in iocs.get("registry", []):
            if "CurrentVersion\\Run" in reg or "Startup" in reg:
                malicious.append({"type": "registry", "value": reg, "reason": "자동실행 등록"})

        # Temp 경로 실행파일
        for fp in iocs.get("file_path", []):
            if any(s in fp.upper() for s in ["\\TEMP\\", "\\TMP\\", "\\APPDATA\\ROAMING\\"]):
                if fp.lower().endswith((".exe", ".dll", ".bat", ".ps1", ".vbs")):
                    malicious.append({"type": "file_path", "value": fp, "reason": "임시 폴더 실행파일"})

        return malicious

    def _empty(self) -> dict:
        return {
            "iocs": {"ip": [], "domain": [], "url": [], "email": [],
                     "file_path": [], "registry": [], "mutex": [], "hash": {}},
            "total_count": 0,
            "malicious_iocs": [],
        }
