from pathlib import Path
from typing import Optional


PROJECT_ROOT = Path(__file__).resolve().parents[4]
AD_SERVICE_ROOT = PROJECT_ROOT / "ad_service" / "service" / "app"


def locate_code_path(method: str, uri: str, attack_type: str) -> dict:
    method = (method or "").upper()
    uri = uri or ""
    attack_type = attack_type or ""

    if attack_type == "SQLi" and method == "GET" and uri == "/purchases":
        return {
            "suspected_file": str(AD_SERVICE_ROOT / "auth.py"),
            "suspected_symbol": "get_key / decode_token / get_current_user",
            "reason": "JWT authentication path is involved before /purchases handler execution.",
        }

    return {
        "suspected_file": None,
        "suspected_symbol": None,
        "reason": "No code mapping found for this event.",
    }