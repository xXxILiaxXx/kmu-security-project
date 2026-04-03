import subprocess
from typing import Generator, List, Optional

from app.config import settings


class DockerWAFLogSource:
    def __init__(self, container_name: Optional[str] = None) -> None:
        self.container_name = container_name or settings.waf_container_name

    def stream_logs(self) -> Generator[str, None, None]:
        process = subprocess.Popen(
            ["docker", "logs", "-f", "--tail", "0", self.container_name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )

        if process.stdout is None:
            return

        try:
            for line in process.stdout:
                cleaned = line.rstrip("\n")
                if cleaned.strip():
                    yield cleaned
        finally:
            process.terminate()

    def tail_logs(self, count: int = 50) -> List[str]:
        result = subprocess.run(
            ["docker", "logs", "--tail", str(count), self.container_name],
            capture_output=True,
            text=True,
        )

        output = result.stdout or ""
        return [line for line in output.splitlines() if line.strip()]