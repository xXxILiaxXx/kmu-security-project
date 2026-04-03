from typing import List, Optional

from pydantic import BaseModel, Field


class ObserverFeatures(BaseModel):
    contains_single_quote: bool = False
    contains_union: bool = False
    contains_select: bool = False
    contains_and_1_eq_0: bool = False
    contains_or_1_eq_1: bool = False
    contains_sql_keyword: bool = False
    kid_length: int = 0
    matched_patterns: List[str] = Field(default_factory=list)


class ObserverEvent(BaseModel):
    event_id: str
    timestamp: str

    client_ip: str
    method: str
    uri: str
    status_code: int

    waf_detected: bool = False
    waf_rule_ids: List[str] = Field(default_factory=list)
    waf_messages: List[str] = Field(default_factory=list)

    authorization_present: bool = False
    authorization_scheme: Optional[str] = None

    jwt_present: bool = False
    jwt_parse_ok: bool = False
    jwt_alg: Optional[str] = None
    jwt_typ: Optional[str] = None
    jwt_kid: Optional[str] = None

    features: ObserverFeatures = Field(default_factory=ObserverFeatures)
    suspicion_score: int = 0
    observer_decision: str = "normal"