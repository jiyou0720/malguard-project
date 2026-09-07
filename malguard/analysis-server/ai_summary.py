"""
ai_summary.py

분석 결과를 Claude API(claude-sonnet-4-6)로 보내 전문적인 보안 분석 요약을 생성합니다.
API 키가 없거나 호출 실패 시 규칙 기반 요약으로 자동 폴백합니다.
"""

import os
import json
import requests

ANTHROPIC_API_KEY = os.environ.get("ANTHROPIC_API_KEY", "")
CLAUDE_MODEL      = "claude-sonnet-4-6"
CLAUDE_API_URL    = "https://api.anthropic.com/v1/messages"


def generate_ai_summary(result: dict) -> str:
    """
    Claude API로 분석 요약 생성.
    API 키 없거나 실패 시 규칙 기반 요약 반환.
    """
    if ANTHROPIC_API_KEY:
        try:
            return _call_claude_api(result)
        except Exception as e:
            print(f"[WARN] Claude API 호출 실패 → 규칙 기반 요약으로 폴백: {e}")

    return _rule_based_summary(result)


def _call_claude_api(result: dict) -> str:
    """Claude API 호출로 전문 보안 요약 생성"""

    # 프롬프트에 넣을 분석 데이터 준비
    static    = result.get("static_analysis", {})
    behaviors = result.get("behavior_logs",   [])
    networks  = result.get("network_logs",    [])
    mitre_ids = result.get("mitre_attack_ids", [])
    risk      = result.get("risk_score",   0)
    mtype     = result.get("malware_type", "UNKNOWN")

    # 핵심 정보만 추려서 토큰 절약
    context = {
        "위험도_점수":      risk,
        "악성코드_유형":    mtype,
        "MITRE_ATT&CK":    mitre_ids,
        "의심_API함수":     static.get("suspicious_imports", []),
        "의심_문자열":      static.get("suspicious_strings", [])[:10],
        "패킹여부":         static.get("is_packed", False),
        "주요_행위":        [b["detail"] for b in behaviors[:8]],
        "네트워크_접속":    [
            f"{n.get('domain') or n.get('ip')} ({n.get('protocol')}:{n.get('port')})"
            + (" [악성]" if n.get("is_malicious") else "")
            for n in networks[:5]
        ],
    }

    prompt = f"""당신은 사이버 보안 전문가입니다.
아래는 악성코드 자동 분석 시스템(MalGuard Sandbox)이 수집한 파일 분석 결과입니다.

분석 결과:
{json.dumps(context, ensure_ascii=False, indent=2)}

위 데이터를 바탕으로 보안 전문가 수준의 분석 요약을 **한국어**로 작성해 주세요.

요구사항:
- 3~5문장으로 간결하게 작성
- 탐지된 악성 행위의 특징과 위험성 설명
- 가능한 경우 악성코드 패밀리 또는 공격 기법 언급
- 마지막에 대응 우선순위 한 줄 권고
- 불확실한 내용은 "의심됩니다" 등으로 표현
- 마크다운 없이 일반 텍스트로 작성"""

    headers = {
        "x-api-key":         ANTHROPIC_API_KEY,
        "anthropic-version": "2023-06-01",
        "content-type":      "application/json",
    }

    payload = {
        "model":      CLAUDE_MODEL,
        "max_tokens": 500,
        "messages": [
            {"role": "user", "content": prompt}
        ],
    }

    response = requests.post(
        CLAUDE_API_URL,
        headers=headers,
        json=payload,
        timeout=30,
    )
    response.raise_for_status()

    data = response.json()
    summary = data["content"][0]["text"].strip()
    print(f"[AI] Claude 요약 생성 완료 ({len(summary)}자)")
    return summary


def _rule_based_summary(result: dict) -> str:
    """Claude API 없을 때 규칙 기반 요약 (폴백)"""
    risk    = result.get("risk_score",   0)
    mtype   = result.get("malware_type", "UNKNOWN")
    static  = result.get("static_analysis", {})
    imports = static.get("suspicious_imports", [])
    mitre   = result.get("mitre_attack_ids", [])

    parts = []

    # 악성코드 유형 설명
    type_desc = {
        "RANSOMWARE": "랜섬웨어 계열 악성코드로 파일 암호화 및 몸값 요구 가능성이 있습니다.",
        "SPYWARE":    "스파이웨어로 키로깅 및 개인정보 탈취 행위가 탐지되었습니다.",
        "BACKDOOR":   "백도어로 외부 C2 서버와 지속적인 통신을 시도합니다.",
        "TROJAN":     "트로이목마로 정상 파일로 위장하여 악성 행위를 수행합니다.",
        "WORM":       "웜 계열로 네트워크를 통한 자가 복제 가능성이 있습니다.",
        "BOTNET":     "봇넷 에이전트로 원격 명령 수신 및 DDoS 공격 가담 가능성이 있습니다.",
    }
    if mtype in type_desc:
        parts.append(type_desc[mtype])

    # 의심 API 언급
    if imports:
        parts.append(f"의심스러운 API 호출({', '.join(imports[:3])})이 탐지되었습니다.")

    # MITRE ATT&CK
    if mitre:
        parts.append(f"MITRE ATT&CK 기법 {', '.join(mitre[:3])}이 매핑되었습니다.")

    # 위험도 권고
    if risk >= 75:
        parts.append("즉각적인 격리 및 정밀 분석이 필요합니다.")
    elif risk >= 40:
        parts.append("주의 수준의 위협이 확인되었습니다. 추가 검토를 권장합니다.")
    elif risk >= 10:
        parts.append("낮은 위험도이나 지속적인 모니터링이 필요합니다.")
    else:
        parts.append("현재 위협이 탐지되지 않았으나 출처를 확인하세요.")

    return " ".join(parts) if parts else "분석이 완료되었습니다."
