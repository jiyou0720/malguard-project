import os
import re

# pefile은 PE(exe/dll) 분석 라이브러리
try:
    import pefile
    PEFILE_AVAILABLE = True
except ImportError:
    PEFILE_AVAILABLE = False

# 의심 API 목록
SUSPICIOUS_APIS = {
    "CreateRemoteThread":    30,
    "VirtualAllocEx":        25,
    "WriteProcessMemory":    25,
    "SetWindowsHookEx":      20,
    "RegSetValueEx":         15,
    "InternetOpenUrl":       15,
    "HttpSendRequest":       15,
    "WinExec":               20,
    "ShellExecute":          15,
    "CreateProcess":         10,
    "OpenProcess":           10,
    "CryptEncrypt":          20,
    "CryptAcquireContext":   15,
}

# 의심 문자열 패턴
SUSPICIOUS_STRINGS = [
    r"cmd\.exe",
    r"powershell",
    r"\\SYSTEM\\",
    r"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}",  # IP 주소
    r"https?://[^\s]{10,}",                    # URL
    r"\.onion",                                # Tor
    r"bitcoin",
    r"ransom",
    r"encrypt",
    r"password",
    r"keylog",
]


class StaticAnalyzer:
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.ext = os.path.splitext(file_path)[1].lower()

    def analyze(self) -> dict:
        result = {
            "file_size": os.path.getsize(self.file_path),
            "file_type": self.ext,
            "is_pe":     False,
            "imports":   [],
            "suspicious_imports": [],
            "suspicious_strings": [],
            "sections":  [],
            "is_packed": False,
            "entropy":   0.0,
        }

        # PE 파일 분석 (exe, dll)
        if self.ext in (".exe", ".dll") and PEFILE_AVAILABLE:
            self._analyze_pe(result)

        # 문자열 추출 (모든 파일)
        self._extract_strings(result)

        return result

    def _analyze_pe(self, result: dict):
        try:
            pe = pefile.PE(self.file_path)
            result["is_pe"] = True

            # Import 함수 추출
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode(errors="ignore")
                    for imp in entry.imports:
                        if imp.name:
                            func_name = imp.name.decode(errors="ignore")
                            result["imports"].append(f"{dll_name}::{func_name}")

                            if func_name in SUSPICIOUS_APIS:
                                result["suspicious_imports"].append(func_name)

            # 섹션 정보 + 패킹 여부 판단 (엔트로피 7.0 이상 = 의심)
            for section in pe.sections:
                name = section.Name.decode(errors="ignore").strip("\x00")
                entropy = section.get_entropy()
                result["sections"].append({
                    "name":    name,
                    "entropy": round(entropy, 2),
                    "size":    section.SizeOfRawData,
                })
                if entropy > 7.0:
                    result["is_packed"] = True
                    result["entropy"] = max(result["entropy"], entropy)

            pe.close()

        except pefile.PEFormatError:
            pass
        except Exception as e:
            print(f"[WARN] PE 분석 오류: {e}")

    def _extract_strings(self, result: dict):
        try:
            with open(self.file_path, "rb") as f:
                content = f.read().decode("latin-1", errors="ignore")

            found = []
            for pattern in SUSPICIOUS_STRINGS:
                matches = re.findall(pattern, content, re.IGNORECASE)
                found.extend(matches[:3])  # 패턴당 최대 3개

            result["suspicious_strings"] = list(set(found))[:20]  # 최대 20개

        except Exception as e:
            print(f"[WARN] 문자열 추출 오류: {e}")
