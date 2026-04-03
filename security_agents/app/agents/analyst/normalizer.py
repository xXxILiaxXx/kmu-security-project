from app.schemas.analyst_result import AnalystResult
from app.schemas.observer_event import ObserverEvent


def _build_human_message(result: AnalystResult, event: ObserverEvent) -> str:
    base = f"Обнаружена угроза типа {result.attack_type} в запросе к {event.uri}."

    if result.exploitation_status == "likely_successful":
        outcome = " Вероятный исход: успешная эксплуатация."
    elif result.exploitation_status == "likely_failed":
        outcome = " Вероятный исход: попытка не удалась."
    elif result.exploitation_status == "backend_error_observed":
        outcome = " Запрос вызвал ошибку backend."
    else:
        outcome = " Зафиксирована попытка эксплуатации."

    severity = f" Уровень опасности: {result.severity}."

    if result.recommended_action == "block_recommended":
        action = " Рекомендуемое действие: блокировка и расследование."
    elif result.recommended_action == "alert_and_record":
        action = " Рекомендуемое действие: регистрация инцидента и уведомление команды."
    elif result.recommended_action == "alert":
        action = " Рекомендуемое действие: уведомление команды."
    else:
        action = " Рекомендуемое действие: запись в журнал."

    details = ""
    if event.jwt_kid:
        details = " Источник подозрения: SQLi-подобная нагрузка в поле kid JWT."

    return base + outcome + severity + action + details


def normalize_analyst_result(data: dict, event: ObserverEvent) -> AnalystResult:
    result = AnalystResult.model_validate(data)

    if not result.is_threat:
        result.attack_type = "false_positive"
        result.severity = "low"
        result.exploitation_status = "attempt_detected"
        result.recommended_action = "log_only"
        result.human_message = _build_human_message(result, event)
        return result

    status_code = event.status_code

    if status_code == 200:
        result.exploitation_status = "likely_successful"
        result.severity = "critical"
        result.recommended_action = "block_recommended"

    elif status_code == 500:
        result.exploitation_status = "backend_error_observed"
        result.severity = "high"
        result.recommended_action = "alert_and_record"

    elif status_code == 401:
        result.exploitation_status = "likely_failed"
        result.severity = "high"
        result.recommended_action = "alert_and_record"

    else:
        if result.severity not in {"medium", "high", "critical"}:
            result.severity = "medium"
        if result.recommended_action == "log_only":
            result.recommended_action = "alert"

    result.human_message = _build_human_message(result, event)
    return result