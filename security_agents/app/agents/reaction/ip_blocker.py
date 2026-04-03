from pathlib import Path

from app.config import settings


def append_ip_to_blocklist(client_ip: str) -> bool:
    """
    Добавляет IP в blocklist.
    Возвращает True, если IP был добавлен впервые.
    Возвращает False, если IP уже был в списке или входное значение пустое.
    """
    if not client_ip:
        return False

    blocklist_path = Path(settings.shared_blocklist_path)
    blocklist_path.parent.mkdir(parents=True, exist_ok=True)

    existing = set()
    if blocklist_path.exists():
        existing = {
            line.strip()
            for line in blocklist_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        }

    if client_ip in existing:
        return False

    with blocklist_path.open("a", encoding="utf-8") as f:
        f.write(client_ip + "\n")

    return True