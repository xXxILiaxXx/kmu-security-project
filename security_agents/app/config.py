from pathlib import Path
import os

from dotenv import load_dotenv


PROJECT_DIR = Path(__file__).resolve().parent.parent
APP_DIR = PROJECT_DIR / "app"

load_dotenv(PROJECT_DIR / ".env")


class Settings:
    mistral_api_key: str = os.getenv("MISTRAL_API_KEY", "")
    waf_container_name: str = os.getenv("WAF_CONTAINER_NAME", "ad-service-waf")
    observer_score_threshold: int = int(os.getenv("OBSERVER_SCORE_THRESHOLD", "5"))
    observer_poll_interval: float = float(os.getenv("OBSERVER_POLL_INTERVAL", "1.0"))

    smtp_host: str = os.getenv("SMTP_HOST", "")
    smtp_port: int = int(os.getenv("SMTP_PORT", "587"))
    smtp_username: str = os.getenv("SMTP_USERNAME", "")
    smtp_password: str = os.getenv("SMTP_PASSWORD", "")
    smtp_use_tls: bool = os.getenv("SMTP_USE_TLS", "true").lower() == "true"
    alert_email_from: str = os.getenv("ALERT_EMAIL_FROM", "")
    alert_email_to: str = os.getenv("ALERT_EMAIL_TO", "")

    data_dir: Path = PROJECT_DIR / "data"
    prompts_dir: Path = APP_DIR / "prompts"
    fixtures_dir: Path = APP_DIR / "fixtures"

    # Общий blocklist между security_agents и ad_service
    shared_blocklist_path: Path = PROJECT_DIR.parent / "shared" / "blocklist.txt"

    # Алиас для обратной совместимости
    blocklist_path: Path = shared_blocklist_path


settings = Settings()