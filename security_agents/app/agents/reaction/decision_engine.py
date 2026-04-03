from app.schemas.analyst_result import AnalystResult


def decide_reaction(result: AnalystResult) -> dict:
    if not result.is_threat:
        return {
            "incident_status": "closed",
            "priority": "low",
            "notify": False,
            "store": True,
            "reaction_type": "log_only",
            "defensive_actions": [],
        }

    if result.attack_type == "SQLi":
        if result.exploitation_status == "likely_successful":
            return {
                "incident_status": "open",
                "priority": "critical",
                "notify": True,
                "store": True,
                "reaction_type": "block_and_alert",
                "defensive_actions": [
                    "block_ip_recommended",
                    "waf_rule_update_recommended",
                    "preserve_request_artifacts",
                ],
            }

        if result.exploitation_status == "backend_error_observed":
            return {
                "incident_status": "open",
                "priority": "high",
                "notify": True,
                "store": True,
                "reaction_type": "alert_and_record",
                "defensive_actions": [
                    "preserve_request_artifacts",
                    "backend_error_review_required",
                    "waf_rule_update_recommended",
                ],
            }

        if result.exploitation_status == "likely_failed":
            return {
                "incident_status": "open",
                "priority": "high",
                "notify": True,
                "store": True,
                "reaction_type": "record_and_alert",
                "defensive_actions": [
                    "preserve_request_artifacts",
                    "monitor_source_recommended",
                ],
            }

    return {
        "incident_status": "open",
        "priority": "medium",
        "notify": True,
        "store": True,
        "reaction_type": "alert",
        "defensive_actions": [
            "manual_review_required",
        ],
    }