from app.agents.reaction.email_notifier import send_email_notification
from app.agents.reaction.ip_blocker import append_ip_to_blocklist
from app.storage.jsonl_store import append_jsonl
from app.config import settings


class ReactionService:
    def __init__(self) -> None:
        self.output_path = settings.data_dir / "incidents.jsonl"

    def react(self, analyst_result, observer_event):
        reaction_type = self._determine_reaction_type(analyst_result)
        defensive_actions = self._determine_defensive_actions(analyst_result)

        blocklist_applied = False
        if "block_ip_recommended" in defensive_actions:
            client_ip = getattr(observer_event, "client_ip", None)
            if client_ip:
                blocklist_applied = append_ip_to_blocklist(client_ip)

        incident = {
            "event_id": analyst_result.event_id,
            "attack_type": analyst_result.attack_type,
            "is_threat": analyst_result.is_threat,
            "severity": analyst_result.severity,
            "exploitation_status": analyst_result.exploitation_status,
            "recommended_action": analyst_result.recommended_action,
            "human_message": analyst_result.human_message,
            "incident_status": "open",
            "priority": analyst_result.severity,
            "reaction_type": reaction_type,
            "defensive_actions": defensive_actions,
            "client_ip": getattr(observer_event, "client_ip", None),
            "uri": getattr(observer_event, "uri", None),
            "method": getattr(observer_event, "method", None),
            "status_code": getattr(observer_event, "status_code", None),
            "jwt_kid": getattr(observer_event, "jwt_kid", None),
            "blocklist_applied": blocklist_applied,
            "code_analysis_performed": getattr(analyst_result, "code_analysis_performed", False),
            "code_risk_level": getattr(analyst_result, "code_risk_level", "unknown"),
            "code_vulnerability_confirmed": getattr(analyst_result, "code_vulnerability_confirmed", False),
            "suspected_file": getattr(analyst_result, "suspected_file", None),
            "suspected_symbol": getattr(analyst_result, "suspected_symbol", None),
            "static_analysis_summary": getattr(analyst_result, "static_analysis_summary", None),
            "fix_recommendation": getattr(analyst_result, "fix_recommendation", None),
        }

        subject = self._build_email_subject(incident)
        body = self._build_email_body(incident)
        send_email_notification(subject, body)

        append_jsonl(self.output_path, incident)
        return incident

    def _determine_reaction_type(self, analyst_result) -> str:
        if analyst_result.severity == "critical" and analyst_result.recommended_action == "block_recommended":
            return "block_and_alert"
        if analyst_result.exploitation_status == "backend_error_observed":
            return "alert_and_record"
        return "record_and_alert"

    def _determine_defensive_actions(self, analyst_result) -> list[str]:
        if analyst_result.severity == "critical":
            return [
                "block_ip_recommended",
                "waf_rule_update_recommended",
                "preserve_request_artifacts",
            ]
        if analyst_result.exploitation_status == "backend_error_observed":
            return [
                "preserve_request_artifacts",
                "backend_error_review_required",
                "waf_rule_update_recommended",
            ]
        return [
            "preserve_request_artifacts",
            "monitor_source_recommended",
        ]

    def _build_email_subject(self, incident: dict) -> str:
        severity_ru = {
            "critical": "КРИТИЧНО",
            "high": "ВЫСОКИЙ РИСК",
            "medium": "СРЕДНИЙ РИСК",
            "low": "НИЗКИЙ РИСК",
        }.get(incident["priority"], incident["priority"].upper())

        if incident.get("code_vulnerability_confirmed"):
            suffix = "уязвимость подтверждена"
        elif incident.get("code_analysis_performed"):
            suffix = "требуется проверка кода"
        else:
            suffix = "требуется анализ"

        return f"[{severity_ru}] {incident['attack_type']} в {incident['uri']} — {suffix}"

    def _build_email_body(self, incident: dict) -> str:
        blocklist_ru = "да" if incident.get("blocklist_applied") else "нет"
        code_analysis_ru = "да" if incident.get("code_analysis_performed") else "нет"
        code_confirmed_ru = "да" if incident.get("code_vulnerability_confirmed") else "нет"

        severity_ru = {
            "critical": "критический",
            "high": "высокий",
            "medium": "средний",
            "low": "низкий",
        }.get(incident.get("severity"), incident.get("severity"))

        exploitation_ru = {
            "likely_successful": "успешная эксплуатация",
            "likely_failed": "попытка не удалась",
            "backend_error_observed": "зафиксирована ошибка backend",
            "attempt_detected": "обнаружена попытка эксплуатации",
        }.get(incident.get("exploitation_status"), incident.get("exploitation_status"))

        reaction_ru = {
            "block_and_alert": "блокировка и уведомление",
            "record_and_alert": "регистрация и уведомление",
            "alert_and_record": "уведомление и регистрация",
        }.get(incident.get("reaction_type"), incident.get("reaction_type"))

        defensive_actions_ru_map = {
            "block_ip_recommended": "блокировка IP-источника",
            "waf_rule_update_recommended": "обновление правил WAF",
            "preserve_request_artifacts": "сохранение артефактов запроса",
            "backend_error_review_required": "разбор backend-ошибки",
            "monitor_source_recommended": "дополнительный мониторинг источника",
        }
        defensive_actions_ru = [
            defensive_actions_ru_map.get(action, action)
            for action in incident.get("defensive_actions", [])
        ]

        lines = [
            "ИНЦИДЕНТ БЕЗОПАСНОСТИ",
            "",
            "Система обнаружила подозрительную активность и сформировала карточку инцидента.",
            "",
            "1. Краткая сводка",
            f"• Тип атаки: {incident.get('attack_type')}",
            f"• Уровень опасности: {severity_ru}",
            f"• Вероятный исход: {exploitation_ru}",
            f"• Эндпоинт: {incident.get('uri')}",
            f"• HTTP-метод: {incident.get('method')}",
            f"• IP-источник: {incident.get('client_ip')}",
            f"• HTTP-статус ответа: {incident.get('status_code')}",
            "",
            "2. Реакция системы",
            f"• Тип реакции: {reaction_ru}",
            f"• IP добавлен в blocklist: {blocklist_ru}",
            "• Рекомендуемые защитные действия:",
        ]

        for action in defensive_actions_ru:
            lines.append(f"  - {action}")

        lines.extend(
            [
                "",
                "3. Описание инцидента",
                incident.get("human_message") or "Нет описания.",
            ]
        )

        if incident.get("code_analysis_performed"):
            lines.extend(
                [
                    "",
                    "4. Анализ риска в коде",
                    f"• Анализ кода выполнен: {code_analysis_ru}",
                    f"• Уровень риска в коде: {incident.get('code_risk_level')}",
                    f"• Уязвимость подтверждена: {code_confirmed_ru}",
                    f"• Предполагаемый файл: {incident.get('suspected_file')}",
                    f"• Предполагаемый участок кода: {incident.get('suspected_symbol')}",
                    "",
                    "Вывод по коду:",
                    incident.get("static_analysis_summary") or "Нет данных.",
                    "",
                    "Рекомендация по исправлению:",
                    incident.get("fix_recommendation") or "Нет данных.",
                ]
            )

        lines.extend(
            [
                "",
                "5. Технические детали",
                f"• event_id: {incident.get('event_id')}",
                f"• jwt_kid: {incident.get('jwt_kid')}",
                f"• Статус инцидента: {incident.get('incident_status')}",
            ]
        )

        return "\n".join(lines)