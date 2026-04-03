from pathlib import Path


def load_code_context(file_path: str, max_chars: int = 12000) -> str:
    if not file_path:
        return ""

    path = Path(file_path)
    if not path.exists():
        return ""

    content = path.read_text(encoding="utf-8")
    return content[:max_chars]