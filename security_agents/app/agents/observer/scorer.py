from app.schemas.observer_event import ObserverFeatures
from app.schemas.waf_event import WAFEvent


def calculate_suspicion_score(features: ObserverFeatures, event: WAFEvent) -> int:
    score = 0

    if features.contains_single_quote:
        score += 2

    if features.contains_union:
        score += 3

    if features.contains_select:
        score += 3

    if features.contains_and_1_eq_0:
        score += 4

    if features.contains_or_1_eq_1:
        score += 4

    if features.contains_sql_keyword:
        score += 1

    if features.kid_length > 20:
        score += 1

    if event.transaction.messages:
        score += 1

    return score


def make_observer_decision(score: int) -> str:
    if score >= 8:
        return "highly_suspicious"
    if score >= 4:
        return "suspicious"
    return "normal"