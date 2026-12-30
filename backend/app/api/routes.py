"""FastAPI route definitions for Day 1 Phishing Guard backend."""

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.core.config import Settings, get_settings
from app.core.security import hash_url_sha256, sanitize_url_input
from app.schemas.scan import (
    HealthResponse,
    ModelMetricsResponse,
    ScanRequest,
    ScanResponse,
)
from app.services.predictor import ModelNotReadyError, PhishingPredictor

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


@router.get("/health", response_model=HealthResponse, tags=["System"])
def health_check(
    settings: Settings = Depends(get_settings),
    predictor: PhishingPredictor = Depends(get_predictor),
) -> HealthResponse:
    """Service liveness and model readiness endpoint."""
    return HealthResponse(
        status="ok" if predictor.is_loaded else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        model_loaded=predictor.is_loaded,
        model_name=predictor.model_name,
        model_version=predictor.model_version,
        database_logging_enabled=settings.enable_db_logging,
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
) -> ScanResponse:
    """Analyze a URL strictly offline and return ML phishing verdict and reasons."""
    try:
        cleaned_url = sanitize_url_input(payload.url, max_length=settings.max_url_length)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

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

    # Optional PostgreSQL persistence when enabled via environment config.
    if settings.enable_db_logging:
        from app.database.session import get_db
        from app.models.scan_log import ScanLog

        db_gen = get_db()
        db = next(db_gen)
        try:
            db.add(
                ScanLog(
                    url_sha256=hash_url_sha256(result.normalized_url),
                    normalized_url=result.normalized_url,
                    verdict=result.verdict,
                    risk_score=result.risk_score,
                    confidence=result.confidence,
                    phishing_probability=result.phishing_probability,
                    model_version=result.model_version,
                    reasons_json=result.reasons,
                    features_json=result.features,
                )
            )
            db.commit()
        finally:
            try:
                next(db_gen)
            except StopIteration:
                pass

    return ScanResponse(
        url=result.url,
        normalized_url=result.normalized_url,
        verdict=result.verdict,  # type: ignore[arg-type]
        risk_score=result.risk_score,
        confidence=result.confidence,
        phishing_probability=result.phishing_probability,
        model_version=result.model_version,
        reasons=result.reasons,
        features=result.features,
    )
