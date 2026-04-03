from pathlib import Path

from app.storage.jsonl_store import append_jsonl


class IncidentStore:
    def __init__(self, path: Path) -> None:
        self.path = path

    def save(self, incident) -> None:
        append_jsonl(self.path, incident)