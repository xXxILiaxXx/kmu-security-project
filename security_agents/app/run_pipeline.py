from app.core.logger import setup_logger
from app.services.analyst_service import AnalystService
from app.services.log_source import DockerWAFLogSource
from app.services.observer_service import ObserverService
from app.services.reaction_service import ReactionService


logger = setup_logger("pipeline_runner")


def main() -> None:
    logger.info("Starting observer + analyst + reaction pipeline")

    log_source = DockerWAFLogSource()
    observer = ObserverService()
    analyst = AnalystService()
    reaction = ReactionService()

    lines = log_source.tail_logs(50)

    logger.info("Read %s raw log lines from WAF container", len(lines))
    logger.info("-" * 60)

    processed_count = 0
    suspicious_count = 0
    analyzed_count = 0
    reacted_count = 0

    for line in lines:
        observer_event = observer.process_raw_line(line)
        if observer_event is None:
            continue

        processed_count += 1

        logger.info(
            "[observer] event_id=%s | uri=%s | status=%s | score=%s | decision=%s",
            observer_event.event_id,
            observer_event.uri,
            observer_event.status_code,
            observer_event.suspicion_score,
            observer_event.observer_decision,
        )

        if observer_event.observer_decision == "normal":
            logger.info("-" * 60)
            continue

        suspicious_count += 1

        logger.warning(
            "[observer suspicious] event_id=%s | jwt_kid=%s | patterns=%s",
            observer_event.event_id,
            observer_event.jwt_kid,
            observer_event.features.matched_patterns,
        )

        analyst_result = analyst.analyze_event(observer_event)
        if analyst_result is None:
            logger.info("[analyst] skipped")
            logger.info("-" * 60)
            continue

        if analyst_result.code_analysis_performed:
            logger.warning(
                "[code analysis] event_id=%s | code_risk_level=%s | confirmed=%s | file=%s | symbol=%s",
                analyst_result.event_id,
                analyst_result.code_risk_level,
                analyst_result.code_vulnerability_confirmed,
                analyst_result.suspected_file,
                analyst_result.suspected_symbol,
            )
            logger.warning(
                "[code analysis summary] %s | fix: %s",
                analyst_result.static_analysis_summary,
                analyst_result.fix_recommendation,
            )


        analyzed_count += 1

        logger.warning(
            "[analyst] event_id=%s | attack_type=%s | is_threat=%s | severity=%s | exploitation_status=%s | action=%s",
            analyst_result.event_id,
            analyst_result.attack_type,
            analyst_result.is_threat,
            analyst_result.severity,
            analyst_result.exploitation_status,
            analyst_result.recommended_action,
        )

        logger.warning("[analyst message] %s", analyst_result.human_message)

        incident = reaction.react(analyst_result, observer_event)
        reacted_count += 1

        logger.warning(
            "[reaction] event_id=%s | priority=%s | incident_status=%s | reaction_type=%s | defensive_actions=%s | blocklist_applied=%s",
            incident["event_id"],
            incident["priority"],
            incident["incident_status"],
            incident["reaction_type"],
            incident["defensive_actions"],
            incident["blocklist_applied"],
        )

        logger.info("-" * 60)

    logger.info("Pipeline finished")
    logger.info("Processed JSON WAF events: %s", processed_count)
    logger.info("Suspicious events: %s", suspicious_count)
    logger.info("Analyzed suspicious events: %s", analyzed_count)
    logger.info("Reacted incidents: %s", reacted_count)


if __name__ == "__main__":
    main()