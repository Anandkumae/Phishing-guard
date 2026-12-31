"""Allowlist and blocklist override service with strict anti-spoofing domain matching.

Matching rules:
- Hostnames are normalized offline (lowercase, trailing dot stripped, IDNA punycode).
- Exact match (`example.com` == `example.com`) ALWAYS takes precedence.
- Subdomain match only triggers when `include_subdomains=True` AND
  `hostname.endswith("." + rule.domain)` (strict dot boundary).
- `example.com` NEVER matches `example.com.attacker.test` or `evil-example.com`.
- Expired overrides (`expires_at <= now`) are ignored.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.entities import AuditLog, DomainOverride
from app.services.feature_extractor import parse_url_safe


def normalize_override_domain(raw_domain: str) -> str:
    """Normalize a bare domain or URL into a canonical lowercase ASCII hostname."""
    cleaned = (raw_domain or "").strip()
    if not cleaned:
        raise ValueError("Domain cannot be empty.")
    if any(ch.isspace() for ch in cleaned):
        raise ValueError("Domain must not contain whitespace.")

    parsed = parse_url_safe(cleaned)
    host = (parsed.ascii_hostname or parsed.hostname or "").strip().lower().rstrip(".")
    if not host or "." not in host:
        if not parsed.has_ip:
            raise ValueError(f"Invalid domain name: '{raw_domain}'.")
    return host


def hostname_matches_override(
    hostname: str,
    rule_domain: str,
    include_subdomains: bool = False,
) -> Tuple[bool, bool]:
    """Check whether `hostname` safely matches `rule_domain`.

    Returns:
        (matched, is_exact_match)
    """
    host = (hostname or "").strip().lower().rstrip(".")
    target = (rule_domain or "").strip().lower().rstrip(".")
    if not host or not target:
        return False, False
    if host == target:
        return True, True
    if include_subdomains and host.endswith(f".{target}"):
        return True, False
    return False, False


def _is_active(override: DomainOverride, now: datetime) -> bool:
    if override.expires_at is None:
        return True
    exp = override.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    return exp > now


def find_matching_override(
    db: Session,
    hostname: str,
    now: Optional[datetime] = None,
) -> Optional[DomainOverride]:
    """Return the highest-precedence active override matching `hostname`, if any."""
    norm_host = (hostname or "").strip().lower().rstrip(".")
    if not norm_host:
        return None
    check_time = now or datetime.now(timezone.utc)

    # Fast exact-match query first.
    exact = db.execute(
        select(DomainOverride).where(DomainOverride.domain == norm_host)
    ).scalar_one_or_none()
    if exact is not None and _is_active(exact, check_time):
        return exact

    # Check active parent-domain rules that explicitly opt in to include_subdomains=True.
    sub_rules = db.execute(
        select(DomainOverride).where(DomainOverride.include_subdomains.is_(True))
    ).scalars().all()
    best: Optional[DomainOverride] = None
    best_len = -1
    for rule in sub_rules:
        if not _is_active(rule, check_time):
            continue
        matched, _ = hostname_matches_override(norm_host, rule.domain, include_subdomains=True)
        # Prefer the most specific (longest) matching parent domain.
        if matched and len(rule.domain) > best_len:
            best = rule
            best_len = len(rule.domain)
    return best


def list_overrides(
    db: Session,
    action: Optional[str] = None,
    domain: Optional[str] = None,
    include_expired: bool = False,
) -> List[DomainOverride]:
    """List persisted domain overrides with optional filtering."""
    stmt = select(DomainOverride).order_by(DomainOverride.updated_at.desc())
    if action:
        stmt = stmt.where(DomainOverride.action == action.lower())
    if domain:
        stmt = stmt.where(DomainOverride.domain == normalize_override_domain(domain))
    rows = list(db.execute(stmt).scalars().all())
    if include_expired:
        return rows
    now = datetime.now(timezone.utc)
    return [row for row in rows if _is_active(row, now)]


def upsert_override(
    db: Session,
    *,
    domain: str,
    action: str,
    reason: str,
    include_subdomains: bool = False,
    created_by: str = "admin",
    actor_user_id: Optional[int] = None,
    expires_at: Optional[datetime] = None,
) -> Tuple[DomainOverride, bool]:
    """Create or update a domain override and append an AuditLog record.

    Returns (override, created_flag).
    """
    norm_domain = normalize_override_domain(domain)
    norm_action = action.strip().lower()
    if norm_action not in {"allow", "block"}:
        raise ValueError("Action must be 'allow' or 'block'.")
    if expires_at is not None and expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    existing = db.execute(
        select(DomainOverride).where(DomainOverride.domain == norm_domain)
    ).scalar_one_or_none()

    created = existing is None
    if existing is None:
        override = DomainOverride(
            domain=norm_domain,
            action=norm_action,
            include_subdomains=bool(include_subdomains),
            reason=reason.strip(),
            created_by=created_by.strip() or "admin",
            created_by_user_id=actor_user_id,
            expires_at=expires_at,
        )
        db.add(override)
        db.flush()
    else:
        existing.action = norm_action
        existing.include_subdomains = bool(include_subdomains)
        existing.reason = reason.strip()
        existing.created_by = created_by.strip() or "admin"
        existing.created_by_user_id = actor_user_id
        existing.expires_at = expires_at
        existing.updated_at = datetime.now(timezone.utc)
        override = existing
        db.flush()

    db.add(
        AuditLog(
            actor_user_id=actor_user_id,
            actor_label=created_by.strip() or "admin",
            action="override_created" if created else "override_updated",
            target_type="domain_override",
            target_id=str(override.id),
            details_json={
                "domain": norm_domain,
                "action": norm_action,
                "include_subdomains": bool(include_subdomains),
                "reason": reason.strip(),
                "expires_at": expires_at.isoformat() if expires_at else None,
            },
        )
    )
    db.commit()
    db.refresh(override)
    return override, created


def delete_override(
    db: Session,
    override_id: int,
    actor_label: str = "admin",
    actor_user_id: Optional[int] = None,
) -> Optional[Tuple[str, bool]]:
    """Delete an override by ID and record an AuditLog entry.

    Returns (domain, include_subdomains) for cache invalidation, or None if not found.
    """
    existing = db.get(DomainOverride, override_id)
    if existing is None:
        return None
    domain = existing.domain
    include_subdomains = existing.include_subdomains
    db.delete(existing)
    db.add(
        AuditLog(
            actor_user_id=actor_user_id,
            actor_label=actor_label,
            action="override_deleted",
            target_type="domain_override",
            target_id=str(override_id),
            details_json={"domain": domain, "include_subdomains": include_subdomains},
        )
    )
    db.commit()
    return domain, include_subdomains
