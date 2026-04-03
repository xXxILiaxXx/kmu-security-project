from typing import Any, Dict, List, Optional, Union

from app.core.jwt_utils import decode_jwt_header_without_verification, split_bearer_token
from app.schemas.observer_event import ObserverFeatures
from app.schemas.waf_event import WAFEvent


SQL_KEYWORDS = [
    "union",
    "select",
    "insert",
    "update",
    "delete",
    "drop",
    "where",
    "from",
    "or",
    "and",
]


def extract_authorization_header(event: WAFEvent) -> Optional[str]:
    headers = event.transaction.request.headers or {}
    return headers.get("Authorization")


def extract_jwt_info(
    authorization_header: Optional[str],
) -> Dict[str, Union[Optional[str], bool, Dict[str, Any]]]:
    result: Dict[str, Union[Optional[str], bool, Dict[str, Any]]] = {
        "authorization_present": False,
        "authorization_scheme": None,
        "jwt_present": False,
        "jwt_parse_ok": False,
        "jwt_alg": None,
        "jwt_typ": None,
        "jwt_kid": None,
        "jwt_header": {},
        "jwt_error": None,
    }

    if not authorization_header:
        return result

    result["authorization_present"] = True

    scheme, token = split_bearer_token(authorization_header)
    result["authorization_scheme"] = scheme

    if not token:
        return result

    result["jwt_present"] = True

    ok, header, error = decode_jwt_header_without_verification(token)
    result["jwt_parse_ok"] = ok
    result["jwt_header"] = header
    result["jwt_error"] = error

    if ok:
        result["jwt_alg"] = header.get("alg")
        result["jwt_typ"] = header.get("typ")
        result["jwt_kid"] = header.get("kid")

    return result


def extract_sqli_features_from_kid(kid: Optional[str]) -> ObserverFeatures:
    if not kid:
        return ObserverFeatures()

    lowered = kid.lower()
    matched_patterns: List[str] = []

    contains_single_quote = "'" in kid
    contains_union = "union" in lowered
    contains_select = "select" in lowered
    contains_and_1_eq_0 = "and 1=0" in lowered
    contains_or_1_eq_1 = "or 1=1" in lowered
    contains_sql_keyword = any(keyword in lowered for keyword in SQL_KEYWORDS)

    if contains_single_quote:
        matched_patterns.append("single_quote")
    if contains_union:
        matched_patterns.append("union")
    if contains_select:
        matched_patterns.append("select")
    if contains_and_1_eq_0:
        matched_patterns.append("and_1_eq_0")
    if contains_or_1_eq_1:
        matched_patterns.append("or_1_eq_1")
    if contains_sql_keyword and "sql_keyword" not in matched_patterns:
        matched_patterns.append("sql_keyword")

    return ObserverFeatures(
        contains_single_quote=contains_single_quote,
        contains_union=contains_union,
        contains_select=contains_select,
        contains_and_1_eq_0=contains_and_1_eq_0,
        contains_or_1_eq_1=contains_or_1_eq_1,
        contains_sql_keyword=contains_sql_keyword,
        kid_length=len(kid),
        matched_patterns=matched_patterns,
    )