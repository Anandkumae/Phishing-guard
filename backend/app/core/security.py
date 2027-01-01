"""Security helpers for input validation and authenticated admin access."""

import base64
import hashlib
import json
import hmac
import re
import secrets
import time
from typing import Optional

from fastapi import Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.database.session import get_db
from app.models.entities import User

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


_PASSWORD_ITERATIONS = 310_000
_ADMIN_TOKEN_TTL_SECONDS = 8 * 60 * 60


def hash_password(password: str) -> str:
    """Hash a password with a random salt using PBKDF2-HMAC-SHA256."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, _PASSWORD_ITERATIONS
    )
    return "pbkdf2_sha256${}${}${}".format(
        _PASSWORD_ITERATIONS,
        base64.urlsafe_b64encode(salt).decode("ascii"),
        base64.urlsafe_b64encode(digest).decode("ascii"),
    )


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a PBKDF2 password hash."""
    try:
        algorithm, rounds, salt_text, digest_text = stored_hash.split("$", 3)
        if algorithm != "pbkdf2_sha256":
            return False
        salt = base64.urlsafe_b64decode(salt_text.encode("ascii"))
        expected = base64.urlsafe_b64decode(digest_text.encode("ascii"))
        actual = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt, int(rounds)
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def create_admin_token(user_id: int, settings=None) -> str:
    """Create a short-lived signed bearer token for an authenticated admin."""
    settings = settings or get_settings()
    if len(settings.admin_token_secret) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin token signing secret must be at least 32 characters.",
        )
    payload = _b64url(
        json.dumps(
            {"sub": user_id, "exp": int(time.time()) + _ADMIN_TOKEN_TTL_SECONDS},
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signature = _b64url(
        hmac.new(
            settings.admin_token_secret.encode("utf-8"),
            payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
    )
    return f"{payload}.{signature}"


def require_admin(
    authorization: Optional[str] = Header(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> User:
    """Validate a signed bearer token and re-check the user's current admin role."""
    if len(settings.admin_token_secret) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin token signing secret must be at least 32 characters.",
        )
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Admin authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload, signature = authorization[7:].split(".", 1)
        expected = _b64url(
            hmac.new(
                settings.admin_token_secret.encode("utf-8"),
                payload.encode("ascii"),
                hashlib.sha256,
            ).digest()
        )
        if not hmac.compare_digest(signature, expected):
            raise ValueError("Invalid token signature.")
        claims = json.loads(
            base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        )
        user_id = int(claims["sub"])
        if int(claims["exp"]) <= int(time.time()):
            raise ValueError("Expired token.")
    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired admin token.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None

    user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if user is None or not user.is_active or user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role required.",
        )
    return user
