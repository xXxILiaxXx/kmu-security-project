import smtplib
from email.message import EmailMessage

from app.config import settings


def send_email_notification(subject: str, body: str) -> None:
    if not all(
        [
            settings.smtp_host,
            settings.smtp_port,
            settings.smtp_username,
            settings.smtp_password,
            settings.alert_email_from,
            settings.alert_email_to,
        ]
    ):
        print("[email stub] SMTP settings are not configured")
        print("subject:", subject)
        print(body)
        return

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = f"KMU Defender <{settings.alert_email_from}>"
    message["To"] = settings.alert_email_to
    message.set_content(body)

    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=20) as server:
        if settings.smtp_use_tls:
            server.starttls()
        server.login(settings.smtp_username, settings.smtp_password)
        server.send_message(message)

    print("[email sent]")
    print("subject:", subject)