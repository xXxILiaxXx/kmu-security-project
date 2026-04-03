import json
from pathlib import Path
from typing import Any



def append_jsonl(path: Path, data: Any) -> None:
    """
    Добавляет одну запись в JSONL-файл.
    """
    path.parent.mkdir(parents=True, exist_ok=True)

    if hasattr(data, "model_dump"):
        payload = data.model_dump()
    else:
        payload = data

    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(payload, ensure_ascii=False) + "\n")