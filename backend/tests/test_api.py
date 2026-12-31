"""Integration tests for FastAPI endpoints and validation."""

from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.main import create_app
from app.services.predictor import PhishingPredictor


def _make_client(settings: Settings) -> TestClient:
    app = create_app()
    app.dependency_overrides[get_settings] = lambda: settings
    client = TestClient(app)
    predictor = PhishingPredictor(settings)
    predictor.load()
    app.state.predictor = predictor
    return client


def test_health_degraded_when_model_missing(temp_settings_missing_model: Settings) -> None:
    client = _make_client(temp_settings_missing_model)
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "degraded"
    assert body["model_loaded"] is False


def test_scan_and_metrics_return_503_when_model_missing(temp_settings_missing_model: Settings) -> None:
    client = _make_client(temp_settings_missing_model)

    scan_resp = client.post("/api/v1/scan", json={"url": "https://example.com"})
    assert scan_resp.status_code == 503
    assert scan_resp.json()["error"] == "http_error"

    metrics_resp = client.get("/api/v1/model/metrics")
    assert metrics_resp.status_code == 503


def test_health_ok_and_scan_response_schema(temp_settings_with_model: Settings) -> None:
    client = _make_client(temp_settings_with_model)

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["model_loaded"] is True

    scan = client.post("/api/v1/scan", json={"url": "https://example.com"})
    assert scan.status_code == 200
    data = scan.json()
    assert set(data.keys()) >= {
        "url",
        "normalized_url",
        "hostname",
        "verdict",
        "risk_level",
        "risk_score",
        "confidence",
        "phishing_probability",
        "decision_source",
        "cache_hit",
        "explanation_method",
        "model_version",
        "top_contributions",
        "reasons",
        "features",
    }
    assert data["verdict"] in {"legitimate", "suspicious", "phishing"}
    assert data["risk_level"] in {"low_risk", "suspicious", "high_risk"}
    assert 0 <= data["risk_score"] <= 100
    assert isinstance(data["reasons"], list) and len(data["reasons"]) >= 1
    assert {"feature", "explanation"}.issubset(data["reasons"][0].keys())

    metrics = client.get("/api/v1/model/metrics")
    assert metrics.status_code == 200
    assert "test_metrics" in metrics.json()


def test_scan_input_validation_errors(temp_settings_with_model: Settings) -> None:
    client = _make_client(temp_settings_with_model)

    # Missing required field -> 422
    r1 = client.post("/api/v1/scan", json={})
    assert r1.status_code == 422
    assert r1.json()["error"] == "validation_error"

    # Empty string -> 422
    r2 = client.post("/api/v1/scan", json={"url": ""})
    assert r2.status_code == 422

    # Whitespace-only -> 400
    r3 = client.post("/api/v1/scan", json={"url": "   "})
    assert r3.status_code == 400

    # Control characters -> 400
    r4 = client.post("/api/v1/scan", json={"url": "https://example.com/\nfoo"})
    assert r4.status_code == 400
