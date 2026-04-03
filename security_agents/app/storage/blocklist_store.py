from pathlib import Path


class BlocklistStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.write_text("", encoding="utf-8")

    def add_ip(self, ip: str) -> bool:
        ip = ip.strip()
        if not ip:
            return False

        existing = self.get_all()
        if ip in existing:
            return False

        with self.path.open("a", encoding="utf-8") as f:
            f.write(ip + "\n")

        return True

    def get_all(self) -> list:
        if not self.path.exists():
            return []

        lines = self.path.read_text(encoding="utf-8").splitlines()
        return [line.strip() for line in lines if line.strip()]