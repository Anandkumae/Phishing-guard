"""FastAPI route definitions for Day 1 + Day 2 Phishing Guard backend.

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
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import (
    hash_url_sha256,
    redact_url_for_storage,
    sanitize_url_input,
    verify_admin_api_key,
)
from app.database.session import create_session, get_db
from app.models.entities import FalsePositiveReport, ScanHistory
from app.schemas.scan import (
    ExplanationReason,
    FalsePositiveReportRequest,
    FalsePositiveReportResponse,
    FeatureContribution,
    HealthResponse,
    ModelMetricsResponse,
    OverrideCreateRequest,
    OverrideResponse,
    ScanHistoryItem,
    ScanHistoryResponse,
    ScanRequest,
    ScanResponse,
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
        stmt.order_by(ScanHistory.created_at.desc()).offset(offset).limit(limit)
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
        status=report.status,
        created_at=report.created_at,
    )


@router.get("/api/v1/overrides", response_model=list[OverrideResponse], tags=["Overrides"])
def get_overrides(
    action: Optional[str] = Query(default=None),
    domain: Optional[str] = Query(default=None),
    include_expired: bool = Query(default=False),
    db: Session = Depends(get_db),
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
    dependencies=[Depends(verify_admin_api_key)],
    tags=["Overrides"],
)
def create_or_update_override(
    payload: OverrideCreateRequest,
    response: Response,
    db: Session = Depends(get_db),
    cache: ScanCacheService = Depends(get_cache),
) -> OverrideResponse:
    """Create or update a domain override, record audit log, and invalidate Redis cache."""
    try:
        override, created = upsert_override(
            db,
            domain=payload.domain,
            action=payload.action,
            reason=payload.reason,
            include_subdomains=payload.include_subdomains,
            created_by=payload.created_by,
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
    dependencies=[Depends(verify_admin_api_key)],
    tags=["Overrides"],
)
def remove_override(
    override_id: int,
    actor: str = Query(default="admin", max_length=120),
    db: Session = Depends(get_db),
    cache: ScanCacheService = Depends(get_cache),
) -> dict:
    """Delete a domain override, write an audit log entry, and invalidate Redis cache."""
    removed = delete_override(db, override_id=override_id, actor_label=actor)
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
