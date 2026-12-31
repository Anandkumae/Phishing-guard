"""Pydantic v2 request and response schemas for the Phishing Guard API (Day 1 + Day 2)."""

from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class FeatureContribution(BaseModel):
    """Per-URL model contribution for a single extracted feature."""

    feature: str
    value: float
    contribution: float
    direction: Literal["increases_risk", "reduces_risk", "neutral"]


class ExplanationReason(BaseModel):
    """Plain-English explanation derived from an actual per-URL feature contribution."""

    feature: str
    explanation: str
    contribution: float = 0.0
    direction: Literal["increases_risk", "reduces_risk", "neutral"] = "neutral"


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
    hostname: str
    verdict: Literal["legitimate", "suspicious", "phishing"]
    risk_level: Literal["low_risk", "suspicious", "high_risk"]
    risk_score: int = Field(..., ge=0, le=100)
    confidence: float = Field(..., ge=0.0, le=1.0)
    phishing_probability: float = Field(..., ge=0.0, le=1.0)
    decision_source: Literal["model", "override_allow", "override_block"] = "model"
    override_reason: Optional[str] = None
    cache_hit: bool = False
    explanation_method: str
    model_version: str
    top_contributions: List[FeatureContribution]
    reasons: List[ExplanationReason]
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
    redis_status: str = "disabled"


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


class ScanHistoryItem(BaseModel):
    """Single privacy-redacted scan history row."""

    id: int
    url_sha256: str
    normalized_domain: str
    url_redacted: str
    verdict: str
    risk_level: str
    risk_score: int
    confidence: float
    phishing_probability: float
    decision_source: str
    model_version: str
    reasons: List[Dict[str, Any]]
    top_contributions: List[Dict[str, Any]]
    cache_hit: bool
    created_at: datetime


class ScanHistoryResponse(BaseModel):
    """Paginated response for GET /api/v1/history."""

    total: int
    limit: int
    offset: int
    items: List[ScanHistoryItem]


class FalsePositiveReportRequest(BaseModel):
    """Payload for POST /api/v1/reports/false-positive."""

    url: str = Field(..., min_length=1, max_length=2048)
    reported_verdict: Literal["legitimate", "suspicious", "phishing"]
    user_reason: str = Field(..., min_length=3, max_length=1000)
    scan_id: Optional[int] = None
    reporter_email: Optional[str] = Field(default=None, max_length=255)


class FalsePositiveReportResponse(BaseModel):
    """Response payload for POST /api/v1/reports/false-positive."""

    id: int
    scan_id: Optional[int]
    url_sha256: str
    normalized_domain: str
    url_redacted: str
    reported_verdict: str
    user_reason: str
    status: str
    created_at: datetime


class OverrideCreateRequest(BaseModel):
    """Payload for POST /api/v1/overrides."""

    domain: str = Field(..., min_length=1, max_length=255)
    action: Literal["allow", "block"]
    reason: str = Field(..., min_length=3, max_length=500)
    include_subdomains: bool = False
    created_by: str = Field(default="admin", min_length=1, max_length=120)
    expires_at: Optional[datetime] = None


class OverrideResponse(BaseModel):
    """Response item for domain override endpoints."""

    id: int
    domain: str
    action: Literal["allow", "block"]
    include_subdomains: bool
    reason: str
    created_by: str
    created_at: datetime
    updated_at: datetime
    expires_at: Optional[datetime] = None
    invalidated_cache_keys: Optional[int] = None


class ErrorResponse(BaseModel):
    """Consistent structured error envelope returned by exception handlers."""

    error: str
    detail: Any
    status_code: int
