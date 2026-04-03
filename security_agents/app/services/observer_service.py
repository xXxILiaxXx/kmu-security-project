from typing import List, Optional

from app.agents.observer.feature_extractor import (
    extract_authorization_header,
    extract_jwt_info,
    extract_sqli_features_from_kid,
)
from app.agents.observer.parser import parse_waf_event_line
from app.agents.observer.scorer import calculate_suspicion_score, make_observer_decision
from app.config import settings
from app.schemas.observer_event import ObserverEvent
from app.schemas.waf_event import WAFEvent
from app.storage.jsonl_store import append_jsonl


class ObserverService:
    def __init__(self) -> None:
        self.output_path = settings.data_dir / "observer_events.jsonl"

    def process_raw_line(self, raw_line: str) -> Optional[ObserverEvent]:
        waf_event = parse_waf_event_line(raw_line)
        if waf_event is None:
            return None

        observer_event = self.build_observer_event(waf_event)
        append_jsonl(self.output_path, observer_event)
        return observer_event

    def build_observer_event(self, waf_event: WAFEvent) -> ObserverEvent:
        transaction = waf_event.transaction

        waf_rule_ids: List[str] = []
        waf_messages: List[str] = []

        for message in transaction.messages:
            waf_messages.append(message.message)
            if message.details.ruleId:
                waf_rule_ids.append(message.details.ruleId)

        authorization_header = extract_authorization_header(waf_event)
        jwt_info = extract_jwt_info(authorization_header)
        jwt_kid = jwt_info.get("jwt_kid")

        features = extract_sqli_features_from_kid(jwt_kid if isinstance(jwt_kid, str) else None)
        suspicion_score = calculate_suspicion_score(features, waf_event)
        observer_decision = make_observer_decision(suspicion_score)

        event_id = transaction.unique_id or f"{transaction.client_ip}:{transaction.time_stamp}:{transaction.request.uri}"

        return ObserverEvent(
            event_id=event_id,
            timestamp=transaction.time_stamp,
            client_ip=transaction.client_ip,
            method=transaction.request.method,
            uri=transaction.request.uri,
            status_code=transaction.response.http_code,
            waf_detected=len(transaction.messages) > 0,
            waf_rule_ids=waf_rule_ids,
            waf_messages=waf_messages,
            authorization_present=bool(jwt_info.get("authorization_present")),
            authorization_scheme=jwt_info.get("authorization_scheme"),
            jwt_present=bool(jwt_info.get("jwt_present")),
            jwt_parse_ok=bool(jwt_info.get("jwt_parse_ok")),
            jwt_alg=jwt_info.get("jwt_alg"),
            jwt_typ=jwt_info.get("jwt_typ"),
            jwt_kid=jwt_info.get("jwt_kid"),
            features=features,
            suspicion_score=suspicion_score,
            observer_decision=observer_decision,
        )