import base64
import json
from typing import Any, Dict, Optional, Tuple


def _pad_base64(data: str) -> str:
    """
    JWT использует base64url без обязательного padding.
    Добавляем '=' при необходимости.
    """
    missing_padding = len(data) % 4
    if missing_padding:
        data += "=" * (4 - missing_padding)
    return data


def split_bearer_token(authorization_header: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Разделяет Authorization header на схему и токен.
    Например:
        'Bearer xxx.yyy.zzz' -> ('Bearer', 'xxx.yyy.zzz')
    """
    if not authorization_header:
        return None, None

    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2:
        return None, None

    scheme, token = parts[0], parts[1].strip()
    if not scheme or not token:
        return None, None

    return scheme, token


def decode_jwt_header_without_verification(token: str) -> Tuple[bool, Dict[str, Any], Optional[str]]:
    """
    Декодирует только header JWT без проверки подписи.
    Возвращает:
        (ok, header_dict, error_message)
    """
    try:
        parts = token.split(".")
        if len(parts) != 3:
            return False, {}, "JWT must contain exactly 3 parts"

        encoded_header = parts[0]
        padded = _pad_base64(encoded_header)
        decoded_bytes = base64.urlsafe_b64decode(padded.encode("utf-8"))
        decoded_str = decoded_bytes.decode("utf-8")
        header = json.loads(decoded_str)

        if not isinstance(header, dict):
            return False, {}, "Decoded JWT header is not a JSON object"

        return True, header, None

    except Exception as exc:
        return False, {}, str(exc)