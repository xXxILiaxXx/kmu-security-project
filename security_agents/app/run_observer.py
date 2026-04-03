from typing import Set

from app.core.logger import setup_logger
from app.services.log_source import DockerWAFLogSource
from app.services.observer_service import ObserverService


logger = setup_logger("observer_runner")


def main() -> None:
    logger.info("Starting observer in stream mode")

    log_source = DockerWAFLogSource()
    observer = ObserverService()
    seen_event_ids: Set[str] = set()

    for raw_line in log_source.stream_logs():
        event = observer.process_raw_line(raw_line)
        if event is None:
            continue

        if event.event_id in seen_event_ids:
            continue

        seen_event_ids.add(event.event_id)

        if event.observer_decision == "normal":
            logger.info(
                "normal event | event_id=%s | uri=%s | status=%s",
                event.event_id,
                event.uri,
                event.status_code,
            )
            continue

        logger.warning(
            "suspicious event | event_id=%s | uri=%s | score=%s | decision=%s | kid=%s | patterns=%s",
            event.event_id,
            event.uri,
            event.suspicion_score,
            event.observer_decision,
            event.jwt_kid,
            event.features.matched_patterns,
        )


if __name__ == "__main__":
    main()