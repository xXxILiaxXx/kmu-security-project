import json
from typing import Any, Dict

from app.config import settings


class MistralAnalystClient:
    def __init__(self) -> None:
        self.api_key = settings.mistral_api_key

    def analyze(self, system_prompt: str, user_prompt: str, event: Dict[str, Any]) -> Dict[str, Any]:
        if not self.api_key:
            return self._mock_response(event)

        try:
            return self._real_mistral_call(system_prompt, user_prompt, event)
        except Exception as exc:
            fallback = self._mock_response(event)
            fallback["raw_model_output"] = f"fallback_to_mock_due_to_error: {exc}"
            return fallback

    def _mock_response(self, event):
        suspicion_score = getattr(event, "suspicion_score", 0)
        status_code = getattr(event, "status_code", 0)
        jwt_kid = getattr(event, "jwt_kid", None)

        features = getattr(event, "features", None)
        matched_patterns = getattr(features, "matched_patterns", []) if features else []

        if suspicion_score >= 10 and status_code == 200:
            severity = "critical"
            exploitation_status = "likely_successful"
            recommended_action = "block_recommended"
            human_message = (
                "Обнаружена угроза типа SQLi в запросе к "
                f"{getattr(event, 'uri', 'unknown')}. "
                "Вероятный исход: успешная эксплуатация. "
                "Уровень опасности: critical. "
                "Рекомендуемое действие: блокировка и расследование. "
                "Источник подозрения: SQLi-подобная нагрузка в поле kid JWT."
            )
        elif suspicion_score >= 10 and status_code >= 500:
            severity = "high"
            exploitation_status = "backend_error_observed"
            recommended_action = "alert_and_record"
            human_message = (
                "Обнаружена угроза типа SQLi в запросе к "
                f"{getattr(event, 'uri', 'unknown')}. "
                "Запрос вызвал ошибку backend. "
                "Уровень опасности: high. "
                "Рекомендуемое действие: регистрация инцидента и уведомление команды. "
                "Источник подозрения: SQLi-подобная нагрузка в поле kid JWT."
            )
        elif suspicion_score >= 5:
            severity = "high"
            exploitation_status = "likely_failed"
            recommended_action = "alert_and_record"
            human_message = (
                "Обнаружена угроза типа SQLi в запросе к "
                f"{getattr(event, 'uri', 'unknown')}. "
                "Вероятный исход: попытка не удалась. "
                "Уровень опасности: high. "
                "Рекомендуемое действие: регистрация инцидента и уведомление команды. "
                "Источник подозрения: SQLi-подобная нагрузка в поле kid JWT."
            )
        else:
            severity = "medium"
            exploitation_status = "attempt_detected"
            recommended_action = "alert_and_record"
            human_message = (
                "Обнаружена подозрительная активность. "
                "Требуется дополнительная проверка."
            )

        return {
            "event_id": getattr(event, "event_id", "unknown"),
            "is_threat": True,
            "attack_type": "SQLi",
            "confidence": 0.95,
            "severity": severity,
            "exploitation_status": exploitation_status,
            "reasoning_summary": (
                "The observer detected strong SQL injection markers inside JWT kid, "
                f"including patterns: {matched_patterns}. "
                f"JWT kid value: {jwt_kid}"
            ),
            "recommended_action": recommended_action,
            "human_message": human_message,
            "raw_model_output": "mock_response",
        }

        if suspicion_score >= 8 and jwt_kid:
            exploitation_status = "attempt_detected"
            severity = "high"

            if status_code == 200:
                exploitation_status = "likely_successful"
                severity = "critical"
            elif status_code == 500:
                exploitation_status = "backend_error_observed"
                severity = "high"
            elif status_code == 401:
                exploitation_status = "likely_failed"
                severity = "medium"

            return {
                "event_id": event["event_id"],
                "is_threat": True,
                "attack_type": "SQLi",
                "confidence": 0.95,
                "severity": severity,
                "exploitation_status": exploitation_status,
                "reasoning_summary": "The observer detected strong SQL injection markers inside JWT kid, including UNION/SELECT patterns and quote-based payload structure.",
                "recommended_action": "alert_and_record",
                "human_message": "Обнаружена подозрительная SQL-инъекция через поле kid в JWT. Требуется регистрация инцидента и уведомление команды.",
                "raw_model_output": "mock_response",
            }

        return {
            "event_id": event["event_id"],
            "is_threat": False,
            "attack_type": "false_positive",
            "confidence": 0.7,
            "severity": "low",
            "exploitation_status": "attempt_detected",
            "reasoning_summary": "The event does not contain enough evidence of a real threat.",
            "recommended_action": "log_only",
            "human_message": "Событие не подтверждено как угроза.",
            "raw_model_output": "mock_response",
        }

    def _real_mistral_call(self, system_prompt: str, user_prompt: str, event: Dict[str, Any]) -> Dict[str, Any]:
        from mistralai import Mistral

        client = Mistral(api_key=self.api_key)

        schema = {
            "type": "object",
            "properties": {
                "event_id": {"type": "string"},
                "is_threat": {"type": "boolean"},
                "attack_type": {"type": "string"},
                "confidence": {"type": "number"},
                "severity": {"type": "string"},
                "exploitation_status": {"type": "string"},
                "reasoning_summary": {"type": "string"},
                "recommended_action": {"type": "string"},
                "human_message": {"type": "string"},
                "raw_model_output": {"type": "string"}
            },
            "required": [
                "event_id",
                "is_threat",
                "attack_type",
                "confidence",
                "severity",
                "exploitation_status",
                "reasoning_summary",
                "recommended_action",
                "human_message",
                "raw_model_output"
            ],
            "additionalProperties": False
        }

        response = client.chat.complete(
            model="mistral-small-latest",
            messages=[
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            response_format={
                "type": "json_schema",
                "json_schema": {
                    "name": "analyst_result",
                    "schema": schema,
                },
            },
        )

        content = response.choices[0].message.content
        if isinstance(content, list):
            text = "".join(
                part.text for part in content if hasattr(part, "text")
            )
        else:
            text = content

        parsed = json.loads(text)
        parsed["event_id"] = getattr(event, "event_id", "unknown")
        parsed["raw_model_output"] = text
        return parsed