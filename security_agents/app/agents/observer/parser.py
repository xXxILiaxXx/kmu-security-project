from typing import Optional

from app.core.json_utils import safe_json_loads
from app.schemas.waf_event import WAFEvent


def parse_waf_event_line(raw_line: str) -> Optional[WAFEvent]:
    """
    Пытается распарсить одну строку лога как JSON-событие WAF.
    Возвращает WAFEvent или None, если строка не подходит.
    """
    raw_line = raw_line.strip()
    if not raw_line:
        return None

    data = safe_json_loads(raw_line)
    if not data:
        return None

    if "transaction" not in data:
        return None

    try:
        return WAFEvent.model_validate(data)
    except Exception:
        return None