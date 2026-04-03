import json
import re


def normalize_code_analysis(raw_text: str) -> dict:
    fallback = {
        "code_risk_level": "unknown",
        "code_vulnerability_confirmed": False,
        "static_analysis_summary": "Code analysis could not be normalized.",
        "fix_recommendation": "Manual review required.",
    }

    if not raw_text:
        return fallback

    text = raw_text.strip()

    # 1. Пробуем как есть
    try:
        data = json.loads(text)
        return {
            "code_risk_level": data.get("code_risk_level", "unknown"),
            "code_vulnerability_confirmed": bool(data.get("code_vulnerability_confirmed", False)),
            "static_analysis_summary": data.get("static_analysis_summary", fallback["static_analysis_summary"]),
            "fix_recommendation": data.get("fix_recommendation", fallback["fix_recommendation"]),
        }
    except Exception:
        pass

    # 2. Пробуем вытащить JSON из ```json ... ```
    fenced_match = re.search(r"```json\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fenced_match:
        try:
            data = json.loads(fenced_match.group(1))
            return {
                "code_risk_level": data.get("code_risk_level", "unknown"),
                "code_vulnerability_confirmed": bool(data.get("code_vulnerability_confirmed", False)),
                "static_analysis_summary": data.get("static_analysis_summary", fallback["static_analysis_summary"]),
                "fix_recommendation": data.get("fix_recommendation", fallback["fix_recommendation"]),
            }
        except Exception:
            pass

    # 3. Пробуем найти первый JSON-объект в тексте
    json_match = re.search(r"(\{.*\})", text, re.DOTALL)
    if json_match:
        try:
            data = json.loads(json_match.group(1))
            return {
                "code_risk_level": data.get("code_risk_level", "unknown"),
                "code_vulnerability_confirmed": bool(data.get("code_vulnerability_confirmed", False)),
                "static_analysis_summary": data.get("static_analysis_summary", fallback["static_analysis_summary"]),
                "fix_recommendation": data.get("fix_recommendation", fallback["fix_recommendation"]),
            }
        except Exception:
            pass

    return fallback