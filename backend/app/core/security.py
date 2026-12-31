"""Security helpers for input validation and optional API key auth."""

import hashlib
import hmac
import re
from typing import Optional

from fastapi import Header, HTTPException, status

from app.core.config import get_settings

# Reject ASCII control characters (including CR/LF/NUL) inside URLs.
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_url_input(raw_url: str, max_length: int = 2048) -> str:
    """Validate and strip raw URL input before offline parsing.

    This service NEVER fetches remote URLs (SSRF-safe by design).
    """
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")

    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")

    if len(cleaned) > max_length:
        raise ValueError(f"URL exceeds maximum allowed length of {max_length} characters.")

    if _CONTROL_CHAR_RE.search(cleaned):
        raise ValueError("URL contains forbidden control characters.")

    if any(ch.isspace() for ch in cleaned):
        raise ValueError("URL must not contain internal whitespace.")

    return cleaned


def hash_url_sha256(url: str) -> str:
    """Return deterministic SHA-256 hex digest for indexing scanned URLs."""
    return hashlib.sha256(url.encode("utf-8", errors="replace")).hexdigest()


def redact_url_for_storage(normalized_url: str) -> str:
    """Strip query parameters, fragments, and userinfo before DB persistence.

    Prevents accidentally logging OAuth tokens, reset codes, or personal data.
    """
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(normalized_url if "://" in normalized_url else f"http://{normalized_url}")
    except ValueError:
        return "<invalid-url>"

    scheme = f"{parts.scheme.lower()}://" if "://" in normalized_url and parts.scheme else ""
    host = (parts.hostname or "").lower().rstrip(".")
    port_suffix = ""
    try:
        if parts.port is not None:
            is_default = (parts.scheme.lower() == "https" and parts.port == 443) or (
                parts.scheme.lower() == "http" and parts.port == 80
            )
            if not is_default:
                port_suffix = f":{parts.port}"
    except ValueError:
        pass
    path = parts.path or ""
    return f"{scheme}{host}{port_suffix}{path}"


def verify_admin_api_key(x_api_key: Optional[str] = Header(default=None)) -> None:
    """Placeholder constant-time API key check for upcoming Admin Console endpoints."""
    settings = get_settings()
    if not settings.admin_api_key:
        return
    if not x_api_key or not hmac.compare_digest(x_api_key, settings.admin_api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
        )
