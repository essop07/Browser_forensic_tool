import re
from typing import Any, Dict

SENSITIVE_KEYS = {"password", "password_value", "value", "token", "access_token", "refresh_token", "secret"}
EMAIL_RE = re.compile(r"([a-zA-Z0-9_.+-]{1,2})[a-zA-Z0-9_.+-]*(@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)")


def redact_text_emails(text: str) -> str:
    """Partially mask email addresses (e.g., kr***@gmail.com)."""
    if not text:
        return text
    return EMAIL_RE.sub(r"\1***\2", text)


def redact_value(val: Any) -> Any:
    """Redact scalar values when marked as sensitive."""
    if val is None:
        return None
    return "[REDACTED]"


def redact_record(record: Dict[str, Any]) -> Dict[str, Any]:
    """Return a shallow-safe redacted copy of a normalized record dictionary."""
    clean = dict(record)
    data = record.get("record_data")
    if isinstance(data, dict):
        clean_data = {}
        for k, v in data.items():
            if k.lower() in SENSITIVE_KEYS:
                clean_data[k] = "[REDACTED]"
            elif isinstance(v, str):
                clean_data[k] = redact_text_emails(v)
            else:
                clean_data[k] = v
        clean["record_data"] = clean_data
    return clean
