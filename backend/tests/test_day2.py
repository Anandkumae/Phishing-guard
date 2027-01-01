"""Day 2 tests: explainability, risk scoring, anti-spoofing overrides, Redis cache, DB, and APIs."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Optional, Set

import joblib
import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sqlalchemy import inspect, select

from app.core.config import Settings, get_settings
from app.core.security import hash_password, redact_url_for_storage
from app.database.session import create_session, get_db, get_engine, init_db, reset_engine
from app.main import create_app
from app.models.entities import (
    AdminLoginAttempt,
    AuditLog,
    FalsePositiveReport,
    ModelVersion,
    RetrainingJob,
    ScanHistory,
    User,
)
from app.services.cache import ScanCacheService, build_scan_cache_key
from app.services.explainer import ModelExplainer
from app.services.feature_extractor import FEATURE_NAMES, extract_features
from app.services.overrides import hostname_matches_override
from app.services.predictor import PhishingPredictor, classify_risk_score


class FakeRedis:
    """Minimal in-memory Redis double implementing GET/SET EX/DEL/SADD/SMEMBERS/SREM/EXPIRE/PING."""

    def __init__(self) -> None:
        self.kv: Dict[str, str] = {}
        self.ttls: Dict[str, int] = {}
        self.sets: Dict[str, Set[str]] = {}

    def ping(self) -> bool:
        return True

    def get(self, key: str) -> Optional[str]:
        return self.kv.get(key)

    def set(self, key: str, value: str, ex: Optional[int] = None) -> bool:
        self.kv[key] = value
        if ex is not None:
            self.ttls[key] = ex
        return True

    def delete(self, key: str) -> int:
        existed = 0
        if key in self.kv:
            del self.kv[key]
            self.ttls.pop(key, None)
            existed = 1
        if key in self.sets:
            del self.sets[key]
            existed = 1
        return existed

    def sadd(self, key: str, *values: str) -> int:
        s = self.sets.setdefault(key, set())
        before = len(s)
        s.update(values)
        return len(s) - before

    def srem(self, key: str, *values: str) -> int:
        s = self.sets.get(key)
        if not s:
            return 0
        before = len(s)
        s.difference_update(values)
        return before - len(s)

    def smembers(self, key: str) -> Set[str]:
        return set(self.sets.get(key, set()))

    def expire(self, key: str, ttl: int) -> bool:
        self.ttls[key] = ttl
        return True


@pytest.fixture()
def day2_env(tmp_path: Path):
    """Build isolated SQLite DB + FakeRedis + fitted HGB model pipeline for Day 2 integration tests."""
    reset_engine()
    db_path = tmp_path / "day2_test.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    model_path = tmp_path / "hgb.joblib"
    metadata_path = tmp_path / "meta.json"
    metrics_path = tmp_path / "metrics.json"

    # Train a tiny real HistGradientBoostingClassifier on synthetic feature patterns for unit testing only.
    rng = np.random.default_rng(7)
    X_rows = rng.normal(loc=0.0, scale=0.2, size=(120, len(FEATURE_NAMES)))
    df_x = pd.DataFrame(X_rows, columns=FEATURE_NAMES)
    # Give clear signal on brand_similarity_risk and suspicious_token_count
    df_x["brand_similarity_risk"] = [0.0] * 60 + [1.0] * 60
    df_x["suspicious_token_count"] = [0.0] * 60 + [3.0] * 60
    y = np.array([0] * 60 + [1] * 60)

    pipe = Pipeline(
        [
            ("imputer", SimpleImputer(strategy="median")),
            ("classifier", HistGradientBoostingClassifier(max_iter=30, max_depth=4, min_samples_leaf=5, random_state=0)),
        ]
    )
    pipe.fit(df_x, y)

    joblib.dump(
        {
            "pipeline": pipe,
            "model_name": "unit_test_hgb",
            "model_version": "test-2.0.0",
            "feature_names": FEATURE_NAMES,
            "threshold": 0.70,
            "trained_at": "2026-12-31T00:00:00+00:00",
        },
        model_path,
    )
    metadata_path.write_text(
        json.dumps({"model_name": "unit_test_hgb", "model_version": "test-2.0.0", "feature_names": FEATURE_NAMES}),
        encoding="utf-8",
    )
    metrics_path.write_text(
        json.dumps(
            {
                "selected_model": "unit_test_hgb",
                "model_version": "test-2.0.0",
                "trained_at": "2026-12-31T00:00:00+00:00",
                "feature_count": len(FEATURE_NAMES),
                "split_strategy": "unit_test_fixture",
                "test_metrics": {"accuracy": 1.0, "precision": 1.0, "recall": 1.0, "f1_score": 1.0, "roc_auc": 1.0, "confusion_matrix": [[1, 0], [0, 1]]},
                "cross_validation": {"folds": 0},
                "dataset_summary": {"final_records": 120},
                "all_models": {},
            }
        ),
        encoding="utf-8",
    )

    settings = Settings(
        database_url=db_url,
        enable_db_logging=True,
        enable_redis_cache=True,
        cache_ttl_seconds=300,
        model_path=model_path,
        metadata_path=metadata_path,
        metrics_path=metrics_path,
        admin_token_secret="unit-test-token-secret-32-characters",
    )
    init_db(db_url)
    admin_db = create_session(db_url)
    admin_db.add(
        User(
            email="admin@example.test",
            username="test-admin",
            password_hash=hash_password("test-password-123"),
            role="admin",
            is_active=True,
        )
    )
    admin_db.commit()
    admin_db.close()
    fake_redis = FakeRedis()
    cache = ScanCacheService(settings, client=fake_redis)
    predictor = PhishingPredictor(settings)
    assert predictor.load() is True

    app = create_app()
    app.dependency_overrides[get_settings] = lambda: settings

    def _override_get_db():
        db = create_session(db_url)
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    client = TestClient(app)
    app.state.predictor = predictor
    app.state.cache = cache

    yield client, settings, fake_redis, db_url, predictor
    reset_engine()


def _admin_headers(client: TestClient) -> Dict[str, str]:
    response = client.post(
        "/api/v1/admin/login",
        json={"username": "test-admin", "password": "test-password-123"},
    )
    assert response.status_code == 200
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def test_risk_policy_and_confidence_separation() -> None:
    assert classify_risk_score(0) == ("legitimate", "low_risk")
    assert classify_risk_score(29) == ("legitimate", "low_risk")
    assert classify_risk_score(30) == ("suspicious", "suspicious")
    assert classify_risk_score(69) == ("suspicious", "suspicious")
    assert classify_risk_score(70) == ("phishing", "high_risk")
    assert classify_risk_score(100) == ("phishing", "high_risk")


def test_url_redaction_strips_query_and_fragment() -> None:
    redacted = redact_url_for_storage("https://example.com/reset?token=secret123&email=a@b.com#top")
    assert redacted == "https://example.com/reset"
    assert "secret123" not in redacted
    assert "a@b.com" not in redacted


def test_anti_spoofing_domain_override_matching() -> None:
    # Exact rule must NEVER match spoofed parent/sibling domains
    assert hostname_matches_override("example.com", "example.com", include_subdomains=False) == (True, True)
    assert hostname_matches_override("sub.example.com", "example.com", include_subdomains=False) == (False, False)
    assert hostname_matches_override("example.com.attacker.test", "example.com", include_subdomains=False) == (False, False)
    assert hostname_matches_override("evil-example.com", "example.com", include_subdomains=False) == (False, False)

    # Subdomain-enabled rule still blocks spoofing!
    assert hostname_matches_override("sub.example.com", "example.com", include_subdomains=True) == (True, False)
    assert hostname_matches_override("example.com.attacker.test", "example.com", include_subdomains=True) == (False, False)
    assert hostname_matches_override("notexample.com", "example.com", include_subdomains=True) == (False, False)


def test_explainer_additivity_and_per_url_reasons(day2_env) -> None:
    _, _, _, _, predictor = day2_env
    phish_url = "https://secure-paypa1-login.example.xyz/account/verify"
    benign_url = "https://example.org"

    res_phish = predictor.predict(phish_url)
    res_benign = predictor.predict(benign_url)

    # Verify model consistency (same URL -> identical probability & risk score)
    res_phish_2 = predictor.predict(phish_url)
    assert res_phish.phishing_probability == res_phish_2.phishing_probability
    assert res_phish.risk_score == res_phish_2.risk_score

    # Verify per-URL additivity of tree-path contributions
    explainer = ModelExplainer(predictor.pipeline, FEATURE_NAMES)
    exp = explainer.explain_row(extract_features(phish_url), verdict=res_phish.verdict)
    raw = predictor.pipeline.named_steps["classifier"].decision_function(
        predictor.pipeline.named_steps["imputer"].transform(
            pd.DataFrame([extract_features(phish_url)], columns=FEATURE_NAMES)
        )
    )[0]
    assert abs(exp.prediction_raw_score - float(raw)) < 1e-4
    assert res_phish.risk_score != res_benign.risk_score
    assert len(res_phish.reasons) >= 1
    assert isinstance(res_phish.reasons[0]["explanation"], str)
    # Confidence for legitimate URL is high even though risk_score is low!
    assert res_benign.confidence >= 0.8 and res_benign.risk_score <= 29


def test_redis_cache_hits_misses_ttl_and_invalidation(day2_env) -> None:
    client, settings, fake_redis, _, _ = day2_env
    headers = _admin_headers(client)
    url = "https://example.com/docs?token=should-not-persist"

    r1 = client.post("/api/v1/scan", json={"url": url})
    assert r1.status_code == 200
    assert r1.json()["cache_hit"] is False

    # Verify deterministic cache key and 300s TTL
    key = build_scan_cache_key(r1.json()["normalized_url"], model_version="test-2.0.0")
    assert key in fake_redis.kv
    assert fake_redis.ttls[key] == 300

    # Second scan hits cache
    r2 = client.post("/api/v1/scan", json={"url": url})
    assert r2.status_code == 200
    assert r2.json()["cache_hit"] is True
    assert r2.json()["risk_score"] == r1.json()["risk_score"]

    # Adding override invalidates cached entry and takes precedence!
    ov = client.post(
        "/api/v1/overrides",
        json={
            "domain": "example.com",
            "action": "block",
            "reason": "Known compromised domain",
            "created_by": "sec-admin",
        },
        headers=headers,
    )
    assert ov.status_code == 201
    assert ov.json()["invalidated_cache_keys"] == 1
    assert key not in fake_redis.kv
    blocklist = client.get("/api/v1/extension/blocklist")
    assert blocklist.status_code == 200
    assert blocklist.json()["rules"] == [
        {"domain": "example.com", "include_subdomains": False}
    ]

    # Subsequent scan returns override_block decision
    r3 = client.post("/api/v1/scan", json={"url": url})
    assert r3.status_code == 200
    assert r3.json()["decision_source"] == "override_block"
    assert r3.json()["verdict"] == "phishing"
    assert r3.json()["risk_score"] == 100

    # Spoofed domain MUST NOT inherit example.com blocklist override!
    r_spoof = client.post("/api/v1/scan", json={"url": "https://example.com.attacker.test"})
    assert r_spoof.status_code == 200
    assert r_spoof.json()["decision_source"] == "model"

    # Model cache invalidation helper removes cached entries
    cache = ScanCacheService(settings, client=fake_redis)
    assert cache.invalidate_all_for_model("test-2.0.0") >= 1


def test_history_redaction_reports_overrides_and_audit_logs(day2_env) -> None:
    client, _, _, db_url, _ = day2_env
    headers = _admin_headers(client)

    # Scan URL containing sensitive query token
    scan_res = client.post("/api/v1/scan", json={"url": "https://example.org/reset?token=TOP_SECRET"})
    assert scan_res.status_code == 200

    hist = client.get("/api/v1/history?domain=example.org", headers=headers)
    assert hist.status_code == 200
    body = hist.json()
    assert body["total"] == 1
    item = body["items"][0]
    assert item["url_redacted"] == "https://example.org/reset"
    assert "TOP_SECRET" not in item["url_redacted"]

    # Submit false positive report (query string must also be redacted)
    fp = client.post(
        "/api/v1/reports/false-positive",
        json={
            "url": "https://example.org/reset?token=ANOTHER_SECRET",
            "reported_verdict": "phishing",
            "user_reason": "This is our internal documentation page.",
            "scan_id": item["id"],
        },
    )
    assert fp.status_code == 201
    assert fp.json()["url_redacted"] == "https://example.org/reset"
    assert "ANOTHER_SECRET" not in fp.json()["url_redacted"]

    # Create allowlist override, list, verify audit log, delete
    ov = client.post(
        "/api/v1/overrides",
        json={
            "domain": "example.org",
            "action": "allow",
            "reason": "Verified legitimate partner",
            "created_by": "admin@example.org",
        },
        headers=headers,
    )
    assert ov.status_code == 201
    ov_id = ov.json()["id"]

    listed = client.get("/api/v1/overrides?action=allow", headers=headers)
    assert listed.status_code == 200
    assert any(row["domain"] == "example.org" for row in listed.json())

    # Expired override should be ignored
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    ov_exp = client.post(
        "/api/v1/overrides",
        json={
            "domain": "expired.example.net",
            "action": "block",
            "reason": "Old incident",
            "expires_at": past,
        },
        headers=headers,
    )
    assert ov_exp.status_code == 201
    r_exp = client.post("/api/v1/scan", json={"url": "https://expired.example.net"})
    assert r_exp.json()["decision_source"] == "model"

    deleted = client.delete(f"/api/v1/overrides/{ov_id}", headers=headers)
    assert deleted.status_code == 200

    # Verify DB rows exist and AuditLog captured override lifecycle
    db = create_session(db_url)
    try:
        assert len(db.execute(select(ScanHistory)).scalars().all()) >= 2
        assert len(db.execute(select(FalsePositiveReport)).scalars().all()) == 1
        actions = [a.action for a in db.execute(select(AuditLog)).scalars().all()]
        assert "override_created" in actions
        assert "override_deleted" in actions
    finally:
        db.close()

    # Verify all 6 required Day 2 tables exist
    tables = set(inspect(get_engine(db_url)).get_table_names())
    assert {
        "users",
        "scan_history",
        "domain_overrides",
        "false_positive_reports",
        "model_versions",
        "audit_logs",
    }.issubset(tables)


def test_admin_auth_dashboard_and_report_review(day2_env) -> None:
    client, settings, _, db_url, predictor = day2_env
    assert client.get("/api/v1/admin/overview").status_code == 401
    assert client.get("/api/v1/history").status_code == 401
    assert client.post(
        "/api/v1/admin/login",
        json={"username": "test-admin", "password": "incorrect-password"},
    ).status_code == 401

    db = create_session(db_url)
    db.add(
        User(
            email="user@example.test",
            username="regular-user",
            password_hash=hash_password("regular-password-123"),
            role="user",
            is_active=True,
        )
    )
    db.commit()
    scan = ScanHistory(
        url_sha256="a" * 64,
        normalized_domain="flagged.example",
        url_redacted="https://flagged.example/login",
        verdict="phishing",
        risk_level="high_risk",
        risk_score=92,
        confidence=0.92,
        phishing_probability=0.92,
        model_version="test-2.0.0",
        reasons_json=[{"feature": "suspicious_tokens", "explanation": "Suspicious URL wording."}],
        top_contributions_json=[],
    )
    db.add(scan)
    db.commit()
    scan_id = scan.id
    db.add(
        ScanHistory(
            url_sha256="b" * 64,
            normalized_domain="second-flagged.example",
            url_redacted="https://second-flagged.example/login",
            verdict="suspicious",
            risk_level="suspicious",
            risk_score=55,
            confidence=0.55,
            phishing_probability=0.55,
            model_version="test-2.0.0",
            reasons_json=[],
            top_contributions_json=[],
        )
    )
    db.commit()
    db.close()
    assert client.post(
        "/api/v1/admin/login",
        json={"username": "regular-user", "password": "regular-password-123"},
    ).status_code == 403

    report_response = client.post(
        "/api/v1/reports/false-positive",
        json={
            "url": "https://flagged.example/login",
            "reported_verdict": "phishing",
            "user_reason": "Our company owns this login portal.",
            "scan_id": scan_id,
        },
    )
    assert report_response.status_code == 201
    unreviewed_report = client.post(
        "/api/v1/reports/false-positive",
        json={
            "url": "https://second-flagged.example/account",
            "reported_verdict": "suspicious",
            "user_reason": "Please review this result.",
        },
    )
    assert unreviewed_report.status_code == 201

    headers = _admin_headers(client)
    history_first = client.get("/api/v1/history?limit=1&offset=0", headers=headers).json()
    history_second = client.get("/api/v1/history?limit=1&offset=1", headers=headers).json()
    assert history_first["total"] == history_second["total"] == 2
    assert history_first["items"][0]["id"] != history_second["items"][0]["id"]
    overview = client.get("/api/v1/admin/overview", headers=headers)
    assert overview.status_code == 200
    assert overview.json()["total_scans"] == 2
    assert overview.json()["phishing_detections"] == 1
    domains = client.get("/api/v1/admin/flagged-domains?limit=1&offset=0", headers=headers)
    assert domains.json()["total"] == 2
    assert len(domains.json()["items"]) == 1
    next_domains = client.get(
        "/api/v1/admin/flagged-domains?limit=1&offset=1",
        headers=headers,
    )
    assert next_domains.json()["total"] == 2
    assert next_domains.json()["items"][0]["domain"] != domains.json()["items"][0]["domain"]
    reports = client.get("/api/v1/admin/reports?status=open", headers=headers)
    report_id = reports.json()["items"][0]["id"]
    reviewed = client.patch(
        f"/api/v1/admin/reports/{report_id}",
        json={"status": "accepted"},
        headers=headers,
    )
    assert reviewed.status_code == 422
    reviewed = client.patch(
        f"/api/v1/admin/reports/{report_id}",
        json={"status": "accepted", "corrected_verdict": "legitimate"},
        headers=headers,
    )
    assert reviewed.status_code == 200
    assert reviewed.json()["status"] == "accepted"
    assert reviewed.json()["corrected_verdict"] == "legitimate"
    assert reviewed.json()["updated_at"] is not None
    accepted_reports = client.get(
        "/api/v1/admin/reports?status=accepted",
        headers=headers,
    ).json()
    assert accepted_reports["items"][0]["corrected_verdict"] == "legitimate"


    first_report_page = client.get(
        "/api/v1/admin/reports?limit=1&offset=0",
        headers=headers,
    ).json()
    second_report_page = client.get(
        "/api/v1/admin/reports?limit=1&offset=1",
        headers=headers,
    ).json()
    assert first_report_page["total"] == second_report_page["total"] == 2
    assert first_report_page["items"][0]["id"] != second_report_page["items"][0]["id"]
    from app.services.retraining import _write_approved_reports

    approved_reports = settings.model_path.parent / "approved_reports.csv"
    assert _write_approved_reports(db_url, approved_reports) == 1
    approved_report_data = approved_reports.read_text(encoding="utf-8")
    assert "https://second-flagged.example/account" in approved_report_data
    assert "https://flagged.example/login" not in approved_report_data

    weak_artifact = settings.model_path.parent / "model_candidate_weak.joblib"
    weak_artifact.write_bytes(b"candidate is rejected before loading")
    db = create_session(db_url)
    db.add(
        ModelVersion(
            version="candidate-weak",
            model_name="weak_candidate",
            artifact_path=str(weak_artifact),
            is_active=False,
            metrics_json={"test_metrics": {"f1_score": 0.1, "recall": 0.1}},
            threshold_config_json={},
        )
    )
    db.commit()
    candidate_id = db.execute(
        select(ModelVersion).where(ModelVersion.version == "candidate-weak")
    ).scalar_one().id
    db.close()
    active_artifact = settings.model_path.read_bytes()
    activation = client.post(
        f"/api/v1/admin/models/{candidate_id}/activate",
        headers=headers,
    )
    assert activation.status_code == 409
    assert settings.model_path.read_bytes() == active_artifact

    approved_path = settings.model_path.parent / "model_candidate_approved.joblib"
    joblib.dump(
        {
            "pipeline": predictor.pipeline,
            "model_name": "approved_candidate",
            "model_version": "candidate-approved",
            "feature_names": FEATURE_NAMES,
            "threshold": 0.5,
            "trained_at": "2027-01-01T00:00:00+00:00",
        },
        approved_path,
    )
    db = create_session(db_url)
    db.add(
        ModelVersion(
            version="candidate-approved",
            model_name="approved_candidate",
            artifact_path=str(approved_path),
            is_active=False,
            metrics_json=predictor.get_metrics(),
            threshold_config_json={"threshold": 0.5},
            trained_at=datetime.now(timezone.utc),
        )
    )
    db.commit()
    approved_id = db.execute(
        select(ModelVersion).where(ModelVersion.version == "candidate-approved")
    ).scalar_one().id
    db.close()
    activated = client.post(
        f"/api/v1/admin/models/{approved_id}/activate",
        headers=headers,
    )
    assert activated.status_code == 200
    assert activated.json()["status"] == "active"
    current_model = client.get("/api/v1/admin/models", headers=headers).json()
    assert current_model["active_model"]["version"] == "candidate-approved"
    assert (settings.model_path.parent / "model_archive_test-2.0.0.joblib").is_file()


def test_admin_password_change_verifies_current_password_and_audits(day2_env) -> None:
    client, _, _, db_url, _ = day2_env
    assert client.patch(
        "/api/v1/admin/password",
        json={
            "current_password": "test-password-123",
            "new_password": "replacement-password-987",
        },
    ).status_code == 401

    headers = _admin_headers(client)
    wrong_current = client.patch(
        "/api/v1/admin/password",
        json={
            "current_password": "incorrect-password",
            "new_password": "replacement-password-987",
        },
        headers=headers,
    )
    assert wrong_current.status_code == 400

    unchanged_password = client.patch(
        "/api/v1/admin/password",
        json={
            "current_password": "test-password-123",
            "new_password": "test-password-123",
        },
        headers=headers,
    )
    assert unchanged_password.status_code == 400

    weak_password = client.patch(
        "/api/v1/admin/password",
        json={
            "current_password": "test-password-123",
            "new_password": "short",
        },
        headers=headers,
    )
    assert weak_password.status_code == 422

    changed = client.patch(
        "/api/v1/admin/password",
        json={
            "current_password": "test-password-123",
            "new_password": "replacement-password-987",
        },
        headers=headers,
    )
    assert changed.status_code == 200
    assert client.post(
        "/api/v1/admin/login",
        json={"username": "test-admin", "password": "test-password-123"},
    ).status_code == 401
    assert client.post(
        "/api/v1/admin/login",
        json={"username": "test-admin", "password": "replacement-password-987"},
    ).status_code == 200

    db = create_session(db_url)
    try:
        password_change_logs = db.execute(
            select(AuditLog).where(AuditLog.action == "admin_password_change")
        ).scalars().all()
        assert len(password_change_logs) == 1
        assert password_change_logs[0].details_json == {}
    finally:
        db.close()


def test_retraining_request_is_audited_before_worker_start(day2_env, monkeypatch) -> None:
    client, _, _, db_url, _ = day2_env
    headers = _admin_headers(client)
    import app.services.retraining as retraining

    started: list[str] = []

    def fake_start(job_id: str, _: str) -> dict:
        started.append(job_id)
        return {"id": job_id, "status": "queued"}

    monkeypatch.setattr(retraining, "start_retraining", fake_start)
    response = client.post(
        "/api/v1/admin/retraining",
        json={"reason": "Validate staged training control flow."},
        headers=headers,
    )
    assert response.status_code == 202
    job_id = response.json()["id"]
    assert started == [job_id]
    persisted_status = client.get(
        f"/api/v1/admin/retraining/{job_id}",
        headers=headers,
    )
    assert persisted_status.status_code == 200
    assert persisted_status.json()["status"] == "queued"
    history = client.get("/api/v1/admin/retraining?limit=5", headers=headers)
    assert history.status_code == 200
    assert history.json()["items"][0]["id"] == job_id

    db = create_session(db_url)
    try:
        assert db.get(RetrainingJob, job_id).reason == "Validate staged training control flow."
        audit = db.execute(
            select(AuditLog).where(
                AuditLog.action == "model_retraining_requested",
                AuditLog.target_id == job_id,
            )
        ).scalar_one()
        assert audit.details_json["reason"] == "Validate staged training control flow."
    finally:
        db.close()


def test_retraining_recovery_marks_stale_jobs_and_resumes_queue(day2_env, monkeypatch) -> None:
    _, _, _, db_url, _ = day2_env
    import app.services.retraining as retraining

    stale_id = "00000000-0000-4000-8000-000000000001"
    queued_id = "00000000-0000-4000-8000-000000000002"
    db = create_session(db_url)
    db.add_all(
        [
            RetrainingJob(
                id=stale_id,
                requested_by="security-admin",
                reason="Interrupted prior run.",
                status="running",
                heartbeat_at=datetime.now(timezone.utc) - timedelta(minutes=5),
            ),
            RetrainingJob(
                id=queued_id,
                requested_by="security-admin",
                reason="Resume committed queued work.",
                status="queued",
            ),
        ]
    )
    db.commit()
    db.close()

    resumed: list[str] = []
    monkeypatch.setattr(
        retraining,
        "start_retraining",
        lambda job_id, _: resumed.append(job_id) or {"id": job_id, "status": "queued"},
    )
    retraining.recover_retraining_jobs(db_url)

    db = create_session(db_url)
    try:
        assert db.get(RetrainingJob, stale_id).status == "failed"
        assert db.get(RetrainingJob, queued_id).status == "queued"
        assert resumed == [queued_id]
    finally:
        db.close()


def test_admin_login_throttling_and_successful_reset(day2_env) -> None:
    client, _, _, db_url, _ = day2_env
    for _ in range(4):
        response = client.post(
            "/api/v1/admin/login",
            json={"username": "test-admin", "password": "incorrect-password"},
        )
        assert response.status_code == 401

    successful = client.post(
        "/api/v1/admin/login",
        json={"username": "test-admin", "password": "test-password-123"},
    )
    assert successful.status_code == 200

    for _ in range(5):
        response = client.post(
            "/api/v1/admin/login",
            json={"username": "test-admin", "password": "incorrect-password"},
        )
        assert response.status_code == 401
    limited = client.post(
        "/api/v1/admin/login",
        json={"username": "test-admin", "password": "incorrect-password"},
    )
    assert limited.status_code == 429
    assert int(limited.headers["Retry-After"]) > 0

    db = create_session(db_url)
    try:
        keys = db.execute(select(AdminLoginAttempt.key_hash)).scalars().all()
        assert len(keys) == 2
        assert all("test-admin" not in key for key in keys)
    finally:
        db.close()


def test_health_reports_redis_status(day2_env) -> None:
    client, _, _, _, _ = day2_env
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["redis_status"] == "ok"


def test_alembic_migration_upgrade_and_downgrade(tmp_path: Path) -> None:
    import os
    import subprocess

    db_file = tmp_path / "alembic_check.db"
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    backend_dir = Path(__file__).resolve().parents[1]

    up = subprocess.run(
        [sys_executable(), "-m", "alembic", "upgrade", "head"],
        cwd=str(backend_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert up.returncode == 0, f"alembic upgrade failed:\n{up.stderr}\n{up.stdout}"

    tables = set(inspect(get_engine(env["DATABASE_URL"])).get_table_names())
    assert {
        "users",
        "scan_history",
        "domain_overrides",
        "false_positive_reports",
        "model_versions",
        "audit_logs",
        "admin_login_attempts",
        "retraining_jobs",
    }.issubset(tables)
    assert "corrected_verdict" in {
        column["name"]
        for column in inspect(get_engine(env["DATABASE_URL"])).get_columns("false_positive_reports")
    }

    down = subprocess.run(
        [sys_executable(), "-m", "alembic", "downgrade", "base"],
        cwd=str(backend_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert down.returncode == 0, f"alembic downgrade failed:\n{down.stderr}\n{down.stdout}"
    reset_engine()


def sys_executable() -> str:
    import sys

    return sys.executable
