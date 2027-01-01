"""Database-backed, privacy-preserving limits for admin login failures."""

from __future__ import annotations

import hashlib
import hmac
import math
from datetime import datetime, timedelta, timezone
from typing import Optional

from sqlalchemy import case, delete, select
from sqlalchemy.orm import Session

from app.models.entities import AdminLoginAttempt

WINDOW = timedelta(minutes=15)
ACCOUNT_ATTEMPT_LIMIT = 5
IP_ATTEMPT_LIMIT = 20
RETENTION = timedelta(days=1)


def _key_hash(scope: str, value: str, secret: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        f"{scope}:{value}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _keys(identity: str, client_ip: str, secret: str) -> tuple[str, str]:
    return (
        _key_hash("account", identity.casefold(), secret),
        _key_hash("ip", client_ip, secret),
    )


def _as_utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def retry_after_seconds(
    db: Session,
    identity: str,
    client_ip: str,
    secret: str,
    now: Optional[datetime] = None,
) -> int:
    """Return remaining blocked seconds, if either privacy-preserving key is locked."""
    current = now or datetime.now(timezone.utc)
    keys = _keys(identity, client_ip, secret)
    rows = db.execute(
        select(AdminLoginAttempt.blocked_until).where(
            AdminLoginAttempt.key_hash.in_(keys),
            AdminLoginAttempt.blocked_until.is_not(None),
        )
    ).scalars().all()
    retry_values = [
        math.ceil((_as_utc(until) - current).total_seconds())
        for until in rows
        if _as_utc(until) > current
    ]
    return max(retry_values, default=0)


def _upsert_failure(
    db: Session,
    key_hash: str,
    limit: int,
    now: datetime,
) -> None:
    values = {
        "key_hash": key_hash,
        "attempt_count": 1,
        "window_started_at": now,
        "blocked_until": None,
        "updated_at": now,
    }
    dialect = db.get_bind().dialect.name
    insert = None
    if dialect == "sqlite":
        from sqlalchemy.dialects.sqlite import insert as dialect_insert

        insert = dialect_insert
    elif dialect == "postgresql":
        from sqlalchemy.dialects.postgresql import insert as dialect_insert

        insert = dialect_insert

    if insert is None:
        row = db.get(AdminLoginAttempt, key_hash)
        if row is None:
            row = AdminLoginAttempt(**values)
            db.add(row)
            return
        if _as_utc(row.window_started_at) <= now - WINDOW:
            row.attempt_count = 1
            row.window_started_at = now
            row.blocked_until = None
        else:
            row.attempt_count += 1
            if row.attempt_count >= limit:
                row.blocked_until = now + WINDOW
        row.updated_at = now
        return

    statement = insert(AdminLoginAttempt).values(**values)
    expired = AdminLoginAttempt.window_started_at <= now - WINDOW
    next_count = case(
        (expired, 1),
        else_=AdminLoginAttempt.attempt_count + 1,
    )
    blocked = case(
        (expired, None),
        (next_count >= limit, now + WINDOW),
        else_=AdminLoginAttempt.blocked_until,
    )
    db.execute(
        statement.on_conflict_do_update(
            index_elements=[AdminLoginAttempt.key_hash],
            set_={
                "attempt_count": next_count,
                "window_started_at": case(
                    (expired, now),
                    else_=AdminLoginAttempt.window_started_at,
                ),
                "blocked_until": blocked,
                "updated_at": now,
            },
        )
    )


def record_login_failure(
    db: Session,
    identity: str,
    client_ip: str,
    secret: str,
    now: Optional[datetime] = None,
) -> None:
    """Count a failed attempt without persisting the account name or client address."""
    current = now or datetime.now(timezone.utc)
    account_key, ip_key = _keys(identity, client_ip, secret)
    db.execute(
        delete(AdminLoginAttempt).where(
            AdminLoginAttempt.updated_at < current - RETENTION
        )
    )
    _upsert_failure(db, account_key, ACCOUNT_ATTEMPT_LIMIT, current)
    _upsert_failure(db, ip_key, IP_ATTEMPT_LIMIT, current)


def clear_login_failures(
    db: Session,
    identity: str,
    client_ip: str,
    secret: str,
) -> None:
    """Reset both counters after valid credentials are supplied."""
    db.execute(
        delete(AdminLoginAttempt).where(
            AdminLoginAttempt.key_hash.in_(_keys(identity, client_ip, secret))
        )
    )
