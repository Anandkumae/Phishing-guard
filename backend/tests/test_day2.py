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
from app.core.security import redact_url_for_storage
from app.database.session import create_session, get_db, get_engine, init_db, reset_engine
from app.main import create_app
from app.models.entities import AuditLog, FalsePositiveReport, ScanHistory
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
    )
    init_db(db_url)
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
    )
    assert ov.status_code == 201
    assert ov.json()["invalidated_cache_keys"] == 1
    assert key not in fake_redis.kv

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

    # Scan URL containing sensitive query token
    scan_res = client.post("/api/v1/scan", json={"url": "https://example.org/reset?token=TOP_SECRET"})
    assert scan_res.status_code == 200

    hist = client.get("/api/v1/history?domain=example.org")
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
    )
    assert ov.status_code == 201
    ov_id = ov.json()["id"]

    listed = client.get("/api/v1/overrides?action=allow")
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
    )
    assert ov_exp.status_code == 201
    r_exp = client.post("/api/v1/scan", json={"url": "https://expired.example.net"})
    assert r_exp.json()["decision_source"] == "model"

    deleted = client.delete(f"/api/v1/overrides/{ov_id}?actor=admin@example.org")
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
    }.issubset(tables)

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
