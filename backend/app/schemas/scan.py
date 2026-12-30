"""Pydantic v2 request and response schemas for the Phishing Guard API."""

from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class ScanRequest(BaseModel):
    """Input payload for POST /api/v1/scan."""

    url: str = Field(
        ...,
        min_length=1,
        max_length=2048,
        description="URL string to analyze strictly offline.",
        examples=["https://example.com"],
    )


class ScanResponse(BaseModel):
    """Response payload for POST /api/v1/scan."""

    url: str
    normalized_url: str
    verdict: Literal["legitimate", "suspicious", "phishing"]
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    phishing_probability: float = Field(..., ge=0.0, le=1.0)
    model_version: str
    reasons: List[str]
    features: Dict[str, float]


class HealthResponse(BaseModel):
    """Response payload for GET /health."""

    status: Literal["ok", "degraded"]
    service: str
    version: str
    model_loaded: bool
    model_name: Optional[str] = None
    model_version: Optional[str] = None
    database_logging_enabled: bool


class ModelMetricsResponse(BaseModel):
    """Response payload for GET /api/v1/model/metrics."""

    model_config = ConfigDict(extra="allow")

    selected_model: str
    model_version: str
    trained_at: str
    feature_count: int
    split_strategy: str
    test_metrics: Dict[str, Any]
    cross_validation: Dict[str, Any]
    dataset_summary: Dict[str, Any]
    all_models: Dict[str, Any]


class ErrorResponse(BaseModel):
    """Consistent structured error envelope returned by exception handlers."""

    error: str
    detail: Any
    status_code: int
