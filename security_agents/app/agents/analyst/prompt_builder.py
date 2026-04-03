import json
from pathlib import Path

from app.config import settings
from app.schemas.observer_event import ObserverEvent


def load_system_prompt() -> str:
    prompt_path = settings.prompts_dir / "analyst_system.txt"
    return prompt_path.read_text(encoding="utf-8")


def build_user_prompt(event: ObserverEvent) -> str:
    event_json = json.dumps(event.model_dump(), ensure_ascii=False, indent=2)

    return (
        "Analyze the following observer event and return a strict JSON verdict.\n\n"
        "Observer event:\n"
        f"{event_json}\n"
    )