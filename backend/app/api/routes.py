"""FastAPI routes for scanning, extension support, and admin operations.

Scan evaluation order (POST /api/v1/scan):
1. Validate URL
2. Normalize hostname & URL
3. Check exact-domain (and opt-in safe subdomain) override
4. Check Redis cache
5. Run ML model prediction + per-URL feature contribution explanation
6. Store verdict in Redis cache and persist redacted record to scan_history
7. Return structured response
"""

from __future__ import annotations

import logging
import math
import re
from datetime import datetime, timedelta, timezone
from typing import Optional
import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import (
    create_admin_token,
    hash_password,
    hash_url_sha256,
    redact_url_for_storage,
    sanitize_url_input,
    require_admin,
    verify_password,
)
from app.database.session import create_session, get_db
from app.models.entities import (
    AuditLog,
    DomainOverride,
    FalsePositiveReport,
    ModelVersion,
    RetrainingJob,
    ScanHistory,
    User,
)
from app.schemas.scan import (
    AdminLoginRequest,
    AdminLoginResponse,
    AdminPasswordChangeRequest,
    ExplanationReason,
    FalsePositiveReviewRequest,
    FalsePositiveReportRequest,
    FalsePositiveReportResponse,
    FalsePositiveReviewResponse,
    FeatureContribution,
    HealthResponse,
    ModelMetricsResponse,
    OverrideCreateRequest,
    OverrideResponse,
    ScanHistoryItem,
    ScanHistoryResponse,
    ScanRequest,
    ScanResponse,
    RetrainingRequest,
)
from app.services.cache import ScanCacheService
from app.services.feature_extractor import extract_features, parse_url_safe
from app.services.overrides import (
    delete_override,
    find_matching_override,
    list_overrides,
    upsert_override,
)
from app.services.predictor import ModelNotReadyError, PhishingPredictor
from app.services.login_throttle import (
    clear_login_failures,
    record_login_failure,
    retry_after_seconds,
)

logger = logging.getLogger(__name__)
router = APIRouter()


def get_predictor(request: Request) -> PhishingPredictor:
    """Retrieve the initialized PhishingPredictor attached to app state."""
    predictor = getattr(request.app.state, "predictor", None)
    if predictor is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Predictor service is not initialized.",
        )
    return predictor


def get_cache(request: Request, settings: Settings = Depends(get_settings)) -> ScanCacheService:
    """Retrieve the ScanCacheService attached to app state (lazy fallback for direct TestClient use)."""
    cache = getattr(request.app.state, "cache", None)
    if cache is None:
        cache = ScanCacheService(settings)
        request.app.state.cache = cache
    return cache


def _try_open_db(settings: Settings) -> Optional[Session]:
    """Open a DB session only when DB logging is enabled; fail safely if Postgres is offline."""
    if not settings.enable_db_logging:
        return None
    try:
        return create_session(settings.database_url)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Database unavailable (%s); continuing without DB persistence.", exc)
        return None


def _persist_scan_history(
    db: Optional[Session],
    response: ScanResponse,
    override_id: Optional[int] = None,
) -> None:
    if db is None:
        return
    try:
        db.add(
            ScanHistory(
                url_sha256=hash_url_sha256(response.normalized_url),
                normalized_domain=response.hostname,
                url_redacted=redact_url_for_storage(response.normalized_url),
                verdict=response.verdict,
                risk_level=response.risk_level,
                risk_score=response.risk_score,
                confidence=response.confidence,
                phishing_probability=response.phishing_probability,
                decision_source=response.decision_source,
                override_id=override_id,
                model_version=response.model_version,
                reasons_json=[r.model_dump() for r in response.reasons],
                top_contributions_json=[c.model_dump() for c in response.top_contributions],
                cache_hit=response.cache_hit,
            )
        )
        db.commit()
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        logger.warning("Failed to persist scan_history record: %s", exc)


@router.get("/health", response_model=HealthResponse, tags=["System"])
def health_check(
    settings: Settings = Depends(get_settings),
    predictor: PhishingPredictor = Depends(get_predictor),
    cache: ScanCacheService = Depends(get_cache),
) -> HealthResponse:
    """Service liveness, model readiness, and Redis cache status endpoint."""
    return HealthResponse(
        status="ok" if predictor.is_loaded else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        model_loaded=predictor.is_loaded,
        model_name=predictor.model_name,
        model_version=predictor.model_version,
        database_logging_enabled=settings.enable_db_logging,
        redis_status=cache.status(),
    )


@router.get(
    "/api/v1/model/metrics",
    response_model=ModelMetricsResponse,
    tags=["Model"],
)
def get_model_metrics(
    predictor: PhishingPredictor = Depends(get_predictor),
) -> ModelMetricsResponse:
    """Return actual evaluation metrics generated during training."""
    try:
        metrics = predictor.get_metrics()
    except ModelNotReadyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc
    return ModelMetricsResponse(**metrics)


@router.post(
    "/api/v1/scan",
    response_model=ScanResponse,
    tags=["Detection"],
)
def scan_url(
    payload: ScanRequest,
    settings: Settings = Depends(get_settings),
    predictor: PhishingPredictor = Depends(get_predictor),
    cache: ScanCacheService = Depends(get_cache),
) -> ScanResponse:
    """Evaluate a URL offline using override precedence, Redis cache, ML model, and explanations."""
    # Step 1: Validate URL input
    try:
        cleaned_url = sanitize_url_input(payload.url, max_length=settings.max_url_length)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    # Step 2: Normalize URL & hostname offline
    try:
        parsed = parse_url_safe(cleaned_url)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid URL input: {exc}",
        ) from exc
    hostname = (parsed.ascii_hostname or parsed.hostname or "").strip().lower().rstrip(".")

    db = _try_open_db(settings)
    try:
        # Step 3: Check exact-domain (and opt-in safe subdomain) override BEFORE cache & model
        if db is not None and hostname:
            try:
                override = find_matching_override(db, hostname)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Override lookup failed (%s); falling back to model.", exc)
                override = None
            if override is not None:
                is_allow = override.action == "allow"
                response = ScanResponse(
                    url=cleaned_url,
                    normalized_url=parsed.normalized_url,
                    hostname=hostname,
                    verdict="legitimate" if is_allow else "phishing",
                    risk_level="low_risk" if is_allow else "high_risk",
                    risk_score=0 if is_allow else 100,
                    confidence=1.0,
                    phishing_probability=0.0 if is_allow else 1.0,
                    decision_source="override_allow" if is_allow else "override_block",
                    override_reason=override.reason,
                    cache_hit=False,
                    explanation_method="domain_override",
                    model_version=predictor.model_version or settings.app_version,
                    top_contributions=[],
                    reasons=[
                        ExplanationReason(
                            feature="domain_override",
                            explanation=(
                                f"Domain '{override.domain}' is explicitly allowlisted: {override.reason}"
                                if is_allow
                                else f"Domain '{override.domain}' is explicitly blocklisted: {override.reason}"
                            ),
                            contribution=0.0,
                            direction="reduces_risk" if is_allow else "increases_risk",
                        )
                    ],
                    features=extract_features(cleaned_url),
                )
                # Step 6 (override path): persist redacted history
                _persist_scan_history(db, response, override_id=override.id)
                # Step 7: return response
                return response

        # Step 4: Check Redis cache
        model_ver = predictor.model_version or settings.app_version
        if predictor.is_loaded:
            cached = cache.get_scan(parsed.normalized_url, model_version=model_ver)
            if cached is not None:
                cached["url"] = cleaned_url
                cached["cache_hit"] = True
                response = ScanResponse(**cached)
                _persist_scan_history(db, response)
                return response

        # Step 5: Run ML model prediction + per-URL feature contributions
        try:
            result = predictor.predict(cleaned_url)
        except ModelNotReadyError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(exc),
            ) from exc
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid URL input: {exc}",
            ) from exc

        response = ScanResponse(
            url=result.url,
            normalized_url=result.normalized_url,
            hostname=result.hostname,
            verdict=result.verdict,  # type: ignore[arg-type]
            risk_level=result.risk_level,  # type: ignore[arg-type]
            risk_score=result.risk_score,
            confidence=result.confidence,
            phishing_probability=result.phishing_probability,
            decision_source="model",
            override_reason=None,
            cache_hit=False,
            explanation_method=result.explanation_method,
            model_version=result.model_version,
            top_contributions=[FeatureContribution(**c) for c in result.top_contributions],
            reasons=[ExplanationReason(**r) for r in result.reasons],
            features=result.features,
        )

        # Step 6: Store verdict in Redis cache & redacted record in DB scan_history
        cache.set_scan(
            normalized_url=response.normalized_url,
            hostname=response.hostname,
            model_version=response.model_version,
            payload=response.model_dump(),
        )
        _persist_scan_history(db, response)

        # Step 7: Return response
        return response
    finally:
        if db is not None:
            db.close()


@router.get("/api/v1/history", response_model=ScanHistoryResponse, tags=["History"])
def get_scan_history(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    verdict: Optional[str] = Query(default=None),
    risk_level: Optional[str] = Query(default=None),
    domain: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> ScanHistoryResponse:
    """Return paginated, privacy-redacted scan history from the database."""
    stmt = select(ScanHistory)
    count_stmt = select(func.count(ScanHistory.id))

    if verdict:
        stmt = stmt.where(ScanHistory.verdict == verdict.lower())
        count_stmt = count_stmt.where(ScanHistory.verdict == verdict.lower())
    if risk_level:
        stmt = stmt.where(ScanHistory.risk_level == risk_level.lower())
        count_stmt = count_stmt.where(ScanHistory.risk_level == risk_level.lower())
    if domain:
        norm = domain.strip().lower().rstrip(".")
        stmt = stmt.where(ScanHistory.normalized_domain == norm)
        count_stmt = count_stmt.where(ScanHistory.normalized_domain == norm)

    total = int(db.execute(count_stmt).scalar_one() or 0)
    rows = db.execute(
        stmt.order_by(ScanHistory.created_at.desc(), ScanHistory.id.desc())
        .offset(offset)
        .limit(limit)
    ).scalars().all()

    return ScanHistoryResponse(
        total=total,
        limit=limit,
        offset=offset,
        items=[
            ScanHistoryItem(
                id=row.id,
                url_sha256=row.url_sha256,
                normalized_domain=row.normalized_domain,
                url_redacted=row.url_redacted,
                verdict=row.verdict,
                risk_level=row.risk_level,
                risk_score=row.risk_score,
                confidence=row.confidence,
                phishing_probability=row.phishing_probability,
                decision_source=row.decision_source,
                model_version=row.model_version,
                reasons=row.reasons_json or [],
                top_contributions=row.top_contributions_json or [],
                cache_hit=row.cache_hit,
                created_at=row.created_at,
            )
            for row in rows
        ],
    )


@router.post(
    "/api/v1/reports/false-positive",
    response_model=FalsePositiveReportResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Reports"],
)
def submit_false_positive_report(
    payload: FalsePositiveReportRequest,
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
) -> FalsePositiveReportResponse:
    """Persist a user-submitted false-positive/false-negative report (URL redacted)."""
    try:
        cleaned = sanitize_url_input(payload.url, max_length=settings.max_url_length)
        parsed = parse_url_safe(cleaned)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    domain = (parsed.ascii_hostname or parsed.hostname or "").strip().lower().rstrip(".")
    report = FalsePositiveReport(
        scan_id=payload.scan_id,
        url_sha256=hash_url_sha256(parsed.normalized_url),
        normalized_domain=domain,
        url_redacted=redact_url_for_storage(parsed.normalized_url),
        reported_verdict=payload.reported_verdict,
        user_reason=payload.user_reason.strip(),
        reporter_email=payload.reporter_email.strip() if payload.reporter_email else None,
        status="open",
    )
    db.add(report)
    db.commit()
    db.refresh(report)

    return FalsePositiveReportResponse(
        id=report.id,
        scan_id=report.scan_id,
        url_sha256=report.url_sha256,
        normalized_domain=report.normalized_domain,
        url_redacted=report.url_redacted,
        reported_verdict=report.reported_verdict,
        user_reason=report.user_reason,
        corrected_verdict=report.corrected_verdict,
        status=report.status,
        created_at=report.created_at,
    )


@router.get("/api/v1/overrides", response_model=list[OverrideResponse], tags=["Overrides"])
def get_overrides(
    action: Optional[str] = Query(default=None),
    domain: Optional[str] = Query(default=None),
    include_expired: bool = Query(default=False),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> list[OverrideResponse]:
    """List allowlist and blocklist domain overrides."""
    try:
        rows = list_overrides(db, action=action, domain=domain, include_expired=include_expired)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return [
        OverrideResponse(
            id=row.id,
            domain=row.domain,
            action=row.action,  # type: ignore[arg-type]
            include_subdomains=row.include_subdomains,
            reason=row.reason,
            created_by=row.created_by,
            created_at=row.created_at,
            updated_at=row.updated_at,
            expires_at=row.expires_at,
        )
        for row in rows
    ]


@router.post(
    "/api/v1/overrides",
    response_model=OverrideResponse,
    status_code=status.HTTP_201_CREATED,
    tags=["Overrides"],
)
def create_or_update_override(
    payload: OverrideCreateRequest,
    response: Response,
    db: Session = Depends(get_db),
    cache: ScanCacheService = Depends(get_cache),
    admin: User = Depends(require_admin),
) -> OverrideResponse:
    """Create or update a domain override, record audit log, and invalidate Redis cache."""
    try:
        override, created = upsert_override(
            db,
            domain=payload.domain,
            action=payload.action,
            reason=payload.reason,
            include_subdomains=payload.include_subdomains,
            created_by=admin.username,
            actor_user_id=admin.id,
            expires_at=payload.expires_at,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    if not created:
        response.status_code = status.HTTP_200_OK

    invalidated = cache.invalidate_domain(
        override.domain,
        include_subdomains=override.include_subdomains,
    )
    return OverrideResponse(
        id=override.id,
        domain=override.domain,
        action=override.action,  # type: ignore[arg-type]
        include_subdomains=override.include_subdomains,
        reason=override.reason,
        created_by=override.created_by,
        created_at=override.created_at,
        updated_at=override.updated_at,
        expires_at=override.expires_at,
        invalidated_cache_keys=invalidated,
    )


@router.delete(
    "/api/v1/overrides/{override_id}",
    status_code=status.HTTP_200_OK,
    tags=["Overrides"],
)
def remove_override(
    override_id: int,
    db: Session = Depends(get_db),
    cache: ScanCacheService = Depends(get_cache),
    admin: User = Depends(require_admin),
) -> dict:
    """Delete a domain override, write an audit log entry, and invalidate Redis cache."""
    removed = delete_override(
        db,
        override_id=override_id,
        actor_label=admin.username,
        actor_user_id=admin.id,
    )
    if removed is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Override {override_id} not found.",
        )
    domain, include_subdomains = removed
    invalidated = cache.invalidate_domain(domain, include_subdomains=include_subdomains)
    return {
        "deleted_id": override_id,
        "domain": domain,
        "invalidated_cache_keys": invalidated,
    }


@router.post(
    "/api/v1/admin/login",
    response_model=AdminLoginResponse,
    tags=["Admin"],
)
def admin_login(
    payload: AdminLoginRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AdminLoginResponse:
    """Authenticate an active admin account and issue a short-lived bearer token."""
    if len(settings.admin_token_secret) < 32:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Admin token signing secret must be at least 32 characters.",
        )
    identity = payload.username.strip()
    client_ip = request.client.host if request.client else "unavailable"
    retry_after = retry_after_seconds(
        db,
        identity,
        client_ip,
        settings.admin_token_secret,
    )
    if retry_after:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )
    user = db.execute(
        select(User).where(
            (User.username == identity) | (User.email == identity)
        )
    ).scalars().all()
    if len(user) != 1 or not user[0].is_active or not verify_password(
        payload.password, user[0].password_hash
    ):
        record_login_failure(
            db,
            identity,
            client_ip,
            settings.admin_token_secret,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user = user[0]
    clear_login_failures(
        db,
        identity,
        client_ip,
        settings.admin_token_secret,
    )
    if user.role != "admin":
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin role required.",
        )
    db.add(
        AuditLog(
            actor_user_id=user.id,
            actor_label=user.username,
            action="admin_login",
            target_type="user",
            target_id=str(user.id),
            details_json={},
        )
    )
    db.commit()
    from app.core.security import _ADMIN_TOKEN_TTL_SECONDS

    return AdminLoginResponse(
        access_token=create_admin_token(user.id, settings),
        expires_in=_ADMIN_TOKEN_TTL_SECONDS,
        username=user.username,
        role=user.role,
    )


@router.patch("/api/v1/admin/password", tags=["Admin"])
def change_admin_password(
    payload: AdminPasswordChangeRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    """Change the authenticated admin password after verifying the current password."""
    if not verify_password(payload.current_password, admin.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect.",
        )
    if verify_password(payload.new_password, admin.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="New password must differ from the current password.",
        )

    admin.password_hash = hash_password(payload.new_password)
    db.add(
        AuditLog(
            actor_user_id=admin.id,
            actor_label=admin.username,
            action="admin_password_change",
            target_type="user",
            target_id=str(admin.id),
            details_json={},
        )
    )
    db.commit()
    return {"message": "Password updated."}


@router.get("/api/v1/extension/blocklist", tags=["Extension"])
def get_extension_blocklist(db: Session = Depends(get_db)) -> dict:
    """Expose active blocklist hostnames for declarativeNetRequest rules."""
    now = datetime.now(timezone.utc)
    rows = db.execute(
        select(DomainOverride).where(DomainOverride.action == "block")
    ).scalars().all()
    rules = []
    for row in rows:
        expires_at = row.expires_at
        if expires_at is not None:
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            if expires_at <= now:
                continue
        rules.append(
            {"domain": row.domain, "include_subdomains": row.include_subdomains}
        )
    return {"rules": sorted(rules, key=lambda rule: rule["domain"])}


@router.get("/api/v1/admin/overview", tags=["Admin"])
def get_admin_overview(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> dict:
    """Return dashboard totals and a real, date-bucketed 14-day scan series."""
    total = int(db.execute(select(func.count(ScanHistory.id))).scalar_one() or 0)
    counts = {
        verdict: int(
            db.execute(
                select(func.count(ScanHistory.id)).where(ScanHistory.verdict == verdict)
            ).scalar_one()
            or 0
        )
        for verdict in ("phishing", "suspicious", "legitimate")
    }
    since = datetime.now(timezone.utc) - timedelta(days=13)
    rows = db.execute(
        select(ScanHistory.created_at, ScanHistory.verdict).where(
            ScanHistory.created_at >= since
        )
    ).all()
    by_day: dict[str, dict[str, int]] = {}
    for index in range(14):
        day = (since + timedelta(days=index)).date().isoformat()
        by_day[day] = {"phishing": 0, "suspicious": 0, "legitimate": 0}
    for created_at, verdict in rows:
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)
        day = created_at.date().isoformat()
        if day in by_day and verdict in by_day[day]:
            by_day[day][verdict] += 1
    return {
        "total_scans": total,
        "phishing_detections": counts["phishing"],
        "suspicious_scans": counts["suspicious"],
        "legitimate_scans": counts["legitimate"],
        "trend": [{"date": day, **values} for day, values in by_day.items()],
    }


@router.get("/api/v1/admin/flagged-domains", tags=["Admin"])
def get_flagged_domains(
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> dict:
    """Aggregate actual suspicious and phishing scan records by domain."""
    grouped = (
        select(
            ScanHistory.normalized_domain,
            func.count(ScanHistory.id).label("scan_count"),
            func.max(ScanHistory.risk_score).label("max_risk_score"),
            func.max(ScanHistory.created_at).label("last_seen"),
        )
        .where(ScanHistory.verdict.in_(("phishing", "suspicious")))
        .group_by(ScanHistory.normalized_domain)
        .subquery()
    )
    total = int(db.execute(select(func.count()).select_from(grouped)).scalar_one() or 0)
    rows = db.execute(
        select(grouped)
        .order_by(grouped.c.last_seen.desc(), grouped.c.normalized_domain.asc())
        .offset(offset)
        .limit(limit)
    ).all()
    return {
        "total": total,
        "items": [
            {
                "domain": row.normalized_domain,
                "scan_count": int(row.scan_count),
                "max_risk_score": int(row.max_risk_score or 0),
                "last_seen": row.last_seen,
            }
            for row in rows
        ]
    }


@router.get("/api/v1/admin/reports", tags=["Admin"])
def get_false_positive_reports(
    report_status: Optional[str] = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> dict:
    """Return paginated user-submitted verdict reports for admin review."""
    stmt = select(FalsePositiveReport)
    count_stmt = select(func.count(FalsePositiveReport.id))
    if report_status:
        if report_status not in {"open", "reviewed", "dismissed", "accepted"}:
            raise HTTPException(status_code=400, detail="Invalid report status.")
        stmt = stmt.where(FalsePositiveReport.status == report_status)
        count_stmt = count_stmt.where(FalsePositiveReport.status == report_status)
    total = int(db.execute(count_stmt).scalar_one() or 0)
    records = db.execute(
        stmt.order_by(FalsePositiveReport.created_at.desc(), FalsePositiveReport.id.desc())
        .offset(offset)
        .limit(limit)
    ).scalars().all()
    return {
        "total": total,
        "items": [
            {
                "id": item.id,
                "scan_id": item.scan_id,
                "normalized_domain": item.normalized_domain,
                "url_redacted": item.url_redacted,
                "reported_verdict": item.reported_verdict,
                "user_reason": item.user_reason,
                "corrected_verdict": item.corrected_verdict,
                "status": item.status,
                "created_at": item.created_at,
            }
            for item in records
        ],
    }


@router.patch(
    "/api/v1/admin/reports/{report_id}",
    response_model=FalsePositiveReviewResponse,
    tags=["Admin"],
)
def review_false_positive_report(
    report_id: int,
    payload: FalsePositiveReviewRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> FalsePositiveReviewResponse:
    """Resolve a user report and persist an audit event."""
    report = db.get(FalsePositiveReport, report_id)
    if report is None:
        raise HTTPException(status_code=404, detail="False-positive report not found.")
    report.status = payload.status
    report.corrected_verdict = (
        payload.corrected_verdict if payload.status == "accepted" else None
    )
    db.add(
        AuditLog(
            actor_user_id=admin.id,
            actor_label=admin.username,
            action="false_positive_report_" + payload.status,
            target_type="false_positive_report",
            target_id=str(report.id),
            details_json={
                "domain": report.normalized_domain,
                "corrected_verdict": report.corrected_verdict,
            },
        )
    )
    db.commit()
    db.refresh(report)
    return FalsePositiveReviewResponse(
        id=report.id,
        status=report.status,
        corrected_verdict=report.corrected_verdict,
        updated_at=report.updated_at,
    )


@router.get("/api/v1/admin/models", tags=["Admin"])
def get_admin_models(
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    """Return loaded-model metrics and database-registered model versions."""
    predictor = get_predictor(request)
    try:
        metrics = predictor.get_metrics()
    except ModelNotReadyError:
        metrics = None
    records = db.execute(
        select(ModelVersion).order_by(ModelVersion.trained_at.desc())
    ).scalars().all()
    return {
        "active_model": {
            "version": predictor.model_version,
            "name": predictor.model_name,
            "loaded": predictor.is_loaded,
            "metrics": metrics,
        },
        "versions": [
            {
                "id": row.id,
                "version": row.version,
                "model_name": row.model_name,
                "is_active": row.is_active,
                "metrics": row.metrics_json,
                "trained_at": row.trained_at,
                "activated_at": row.activated_at,
            }
            for row in records
        ],
    }


@router.post("/api/v1/admin/retraining", status_code=202, tags=["Admin"])
def start_retraining(
    payload: RetrainingRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
) -> dict:
    """Persist an audited training request before starting its background worker."""
    active_job = db.execute(
        select(RetrainingJob.id)
        .where(RetrainingJob.status.in_(("queued", "running")))
        .limit(1)
    ).scalar_one_or_none()
    if active_job is not None:
        raise HTTPException(status_code=409, detail="A retraining job is already queued or running.")
    job = RetrainingJob(
        id=str(uuid.uuid4()),
        requested_by_user_id=admin.id,
        requested_by=admin.username,
        reason=payload.reason,
        status="queued",
        message="Training request is queued.",
    )
    db.add(job)
    db.add(
        AuditLog(
            actor_user_id=admin.id,
            actor_label=admin.username,
            action="model_retraining_requested",
            target_type="model_retraining",
            target_id=job.id,
            details_json={"reason": payload.reason},
        )
    )
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="A retraining job is already queued or running.",
        ) from exc
    try:
        from app.services.retraining import start_retraining as launch_retraining

        return launch_retraining(
            job.id,
            db.get_bind().url.render_as_string(hide_password=False),
        )
    except ValueError as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@router.post("/api/v1/admin/models/{model_id}/activate", tags=["Admin"])
def activate_model_version(
    model_id: int,
    request: Request,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
    settings: Settings = Depends(get_settings),
) -> dict:
    """Activate an explicitly approved candidate after checking its held-out metrics."""
    import json
    import shutil
    import tempfile
    from pathlib import Path

    candidate = db.get(ModelVersion, model_id)
    if candidate is None:
        raise HTTPException(status_code=404, detail="Model version not found.")
    if candidate.is_active:
        return {"id": candidate.id, "version": candidate.version, "status": "already_active"}

    candidate_path = Path(candidate.artifact_path).resolve()
    artifacts_dir = (settings.model_path.parent).resolve()
    try:
        candidate_path.relative_to(artifacts_dir)
    except ValueError:
        raise HTTPException(status_code=400, detail="Candidate artifact path is invalid.") from None
    if not candidate_path.is_file() or not candidate_path.name.startswith("model_candidate_"):
        raise HTTPException(status_code=409, detail="Candidate artifact is missing or invalid.")

    predictor = get_predictor(request)
    try:
        active_metrics_payload = predictor.get_metrics()
    except ModelNotReadyError as exc:
        raise HTTPException(
            status_code=503,
            detail="Active model evaluation metrics are unavailable; candidate activation is blocked.",
        ) from exc
    active_metrics = active_metrics_payload.get("test_metrics")
    candidate_metrics = candidate.metrics_json.get("test_metrics", {})
    if not isinstance(active_metrics, dict) or not isinstance(candidate_metrics, dict):
        raise HTTPException(
            status_code=409,
            detail="Active or candidate evaluation metrics are invalid; candidate activation is blocked.",
        )
    for metric in ("f1_score", "recall"):
        current_value = active_metrics.get(metric)
        candidate_value = candidate_metrics.get(metric)
        try:
            current_value = float(current_value)
            candidate_value = float(candidate_value)
        except (TypeError, ValueError):
            raise HTTPException(
                status_code=409,
                detail=f"Active or candidate {metric} is missing; candidate activation is blocked.",
            ) from None
        if not math.isfinite(current_value) or not math.isfinite(candidate_value):
            raise HTTPException(
                status_code=409,
                detail=f"Active or candidate {metric} is invalid; candidate activation is blocked.",
            )
        if candidate_value < current_value:
            raise HTTPException(
                status_code=409,
                detail=f"Candidate {metric} ({candidate_value}) is below active model ({current_value}).",
            )

    candidate_settings = settings.model_copy(
        update={
            "model_path": candidate_path,
            "metadata_path": candidate_path.with_name("candidate_metadata_missing.json"),
            "metrics_path": candidate_path.with_name("candidate_metrics_missing.json"),
        }
    )
    candidate_predictor = PhishingPredictor(candidate_settings)
    if not candidate_predictor.load():
        raise HTTPException(
            status_code=409,
            detail=f"Candidate model failed validation: {candidate_predictor.load_error}",
        )
    try:
        candidate_predictor.predict("https://example.com")
    except Exception as exc:
        raise HTTPException(
            status_code=409,
            detail=f"Candidate model inference check failed: {exc}",
        ) from exc

    import joblib

    bundle = joblib.load(candidate_path)
    if not isinstance(bundle, dict) or "pipeline" not in bundle:
        raise HTTPException(
            status_code=409,
            detail="Candidate artifact does not contain a supported model bundle.",
        )
    metadata = {
        "model_name": bundle.get("model_name", candidate.model_name),
        "model_version": bundle.get("model_version", candidate.version),
        "trained_at": bundle.get("trained_at"),
        "feature_names": bundle.get("feature_names", []),
        "feature_count": len(bundle.get("feature_names", [])),
        "threshold": bundle.get("threshold"),
        "deployment_approved_by": admin.username,
    }
    destinations = [
        (candidate_path, settings.model_path),
        (None, settings.metadata_path),
        (None, settings.metrics_path),
    ]
    settings.model_path.parent.mkdir(parents=True, exist_ok=True)
    settings.metadata_path.parent.mkdir(parents=True, exist_ok=True)
    settings.metrics_path.parent.mkdir(parents=True, exist_ok=True)
    temp_dir = Path(tempfile.mkdtemp(prefix="phishing-guard-activation-"))
    backups: dict[Path, Optional[Path]] = {}
    temp_files: dict[Path, Path] = {}
    previous_predictor = predictor
    archived_model: Optional[Path] = None
    try:
        active_version = predictor.model_version
        if (
            active_version
            and re.fullmatch(r"[A-Za-z0-9._-]{1,64}", active_version)
            and db.execute(
                select(ModelVersion).where(ModelVersion.version == active_version)
            ).scalar_one_or_none()
            is None
        ):
            active_bundle = joblib.load(settings.model_path)
            trained_at = active_bundle.get("trained_at") if isinstance(active_bundle, dict) else None
            try:
                active_trained_at = datetime.fromisoformat(str(trained_at).replace("Z", "+00:00"))
            except (TypeError, ValueError):
                active_trained_at = None
            if active_trained_at is not None:
                archive_path = artifacts_dir / f"model_archive_{active_version}.joblib"
                if not archive_path.exists():
                    shutil.copy2(settings.model_path, archive_path)
                    archived_model = archive_path
                db.add(
                    ModelVersion(
                        version=active_version,
                        model_name=predictor.model_name or "unknown",
                        artifact_path=str(archive_path),
                        is_active=True,
                        metrics_json=active_metrics_payload,
                        threshold_config_json={"threshold": predictor.threshold},
                        trained_at=active_trained_at,
                    )
                )

        payloads = [None, json.dumps(metadata, indent=2), json.dumps(candidate.metrics_json, indent=2)]
        for index, (_, destination) in enumerate(destinations):
            backup = temp_dir / f"backup-{index}"
            if destination.exists():
                shutil.copy2(destination, backup)
                backups[destination] = backup
            else:
                backups[destination] = None
            staged = destination.with_name(destination.name + f".{model_id}.staged")
            if index == 0:
                shutil.copy2(candidate_path, staged)
            else:
                staged.write_text(payloads[index] or "", encoding="utf-8")
            temp_files[destination] = staged

        for destination, staged in temp_files.items():
            staged.replace(destination)

        activated_predictor = PhishingPredictor(settings)
        if not activated_predictor.load():
            raise RuntimeError(
                f"Activated artifact failed to load: {activated_predictor.load_error}"
            )
        request.app.state.predictor = activated_predictor

        for version in db.execute(select(ModelVersion)).scalars().all():
            version.is_active = version.id == candidate.id
        candidate.activated_at = datetime.now(timezone.utc)
        db.add(
            AuditLog(
                actor_user_id=admin.id,
                actor_label=admin.username,
                action="model_version_activated",
                target_type="model_version",
                target_id=str(candidate.id),
                details_json={"version": candidate.version},
            )
        )
        db.commit()
    except Exception as exc:
        db.rollback()
        request.app.state.predictor = previous_predictor
        for destination, backup in backups.items():
            if backup is not None and backup.exists():
                backup.replace(destination)
            elif destination.exists():
                destination.unlink()
        if archived_model is not None and archived_model.exists():
            archived_model.unlink()
        raise HTTPException(
            status_code=500,
            detail=f"Model activation failed; previous active model restored: {exc}",
        ) from exc
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
        for staged in temp_files.values():
            if staged.exists():
                staged.unlink()
    return {"id": candidate.id, "version": candidate.version, "status": "active"}


@router.get("/api/v1/admin/retraining", tags=["Admin"])
def list_retraining_jobs(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> dict:
    """Return durable retraining-job history in reverse creation order."""
    total = int(
        db.execute(select(func.count(RetrainingJob.id))).scalar_one() or 0
    )
    jobs = db.execute(
        select(RetrainingJob)
        .order_by(RetrainingJob.created_at.desc(), RetrainingJob.id.desc())
        .offset(offset)
        .limit(limit)
    ).scalars().all()
    from app.services.retraining import serialize_job

    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [serialize_job(job) for job in jobs],
    }


@router.get("/api/v1/admin/retraining/{job_id}", tags=["Admin"])
def get_retraining_status(
    job_id: str,
    db: Session = Depends(get_db),
    _admin: User = Depends(require_admin),
) -> dict:
    """Read status persisted in the database, including after an API restart."""
    job = db.get(RetrainingJob, job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Retraining job not found.")
    from app.services.retraining import serialize_job

    return serialize_job(job)
