import json
from typing import Any, Optional


def safe_json_loads(raw: str) -> Optional[dict]:
    """
    Безопасно пытается распарсить строку как JSON.
    Возвращает dict или None, если строка не является валидным JSON-объектом.
    """
    try:
        value = json.loads(raw)
        if isinstance(value, dict):
            return value
        return None
    except json.JSONDecodeError:
        return None


def to_pretty_json(data: Any) -> str:
    """
    Преобразует объект в красивый JSON-вид для отладки/логов.
    """
    return json.dumps(data, ensure_ascii=False, indent=2)