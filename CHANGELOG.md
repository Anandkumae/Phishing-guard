# Changelog

All notable changes to Phishing Guard will be documented in this file.

## [2.1.0] - 2026-12-31 (v2.0.0 Model Retraining — Path-Length Bias Eliminated)
### Changed
- Added real benign full-URL dataset (`pdd_legitimate_benign.txt`, 36,400 URLs across 14,302 hosts; `95.1%` non-root paths) combined with PhishTank, OpenPhish, and 10,000 Tranco root domains (`76,815` deduplicated records across `25,514` registrable domains; `path > 1`: `70.9%` legitimate vs `75.3%` phishing).
- Excluded `has_https` and `has_http` (`32` scheme-agnostic features) after ablation confirmed temporal HTTPS bias between legacy benign URLs (`51.9%` HTTPS) and modern PhishTank feeds (`95.7%` HTTPS).
- Added `ml/training/retrain_v2.py` and generated `ml/evaluation/evaluation_report_v2.md` / `ml/evaluation/metrics_v2.json`.
- Updated `backend/app/services/predictor.py` to accept valid ordered feature subsets of `FEATURE_NAMES` (while still rejecting unknown or empty features).
- Promoted `hgb_scheme_agnostic_32` (`v2.0.0`, held-out `F1=0.9444`, `ROC-AUC=0.9873`, `CV F1=0.9166 +/- 0.0344`) to `ml/artifacts/model.joblib`, `model_metadata.json`, `metrics.json`, and registered it as active in PostgreSQL `model_versions`.
- Deep-path benign URL false positives dropped from `risk_score=100` (v1.0.0) to `risk_score=0..15` (v2.0.0).

### Fixed
- Shifted default Docker Compose host ports to `5435` (PostgreSQL) and `6381` (Redis) via configurable env vars to avoid port collisions with existing local services.

## [2.0.0] - 2026-12-31 (Day 2 Intelligence, Explainability & Persistence)
### Added
- Per-URL explainability service (`backend/app/services/explainer.py`): native XGBoost TreeSHAP (`pred_contribs=True`), automatic SHAP `TreeExplainer` support when installed, and exact additive tree-path (Saabas) decomposition for `HistGradientBoostingClassifier` and `RandomForestClassifier`, converted into plain-English per-prediction reasons.
- Risk-score policy mapping (`0–29` low risk, `30–69` suspicious, `70–100` high risk) kept explicitly distinct from model confidence (`max(p, 1-p)`).
- Domain allowlist/blocklist override service (`backend/app/services/overrides.py`) with strict anti-spoofing exact/opt-in-subdomain matching, expiry handling, and audit logging.
- Redis caching service (`backend/app/services/cache.py`) with deterministic keys (`scan:{model_version}:{sha256}`), TTL expiration, domain-level invalidation on override changes, model-activation invalidation, and graceful fail-open behavior.
- Core Day 2 SQLAlchemy ORM tables (`users`, `scan_history`, `domain_overrides`, `false_positive_reports`, `model_versions`, `audit_logs`) and Alembic migration (`backend/alembic/versions/0001_day2_core_tables.py`).
- Privacy-preserving URL redaction (`redact_url_for_storage`) stripping query parameters and fragments before storing `scan_history` and `false_positive_reports`.
- New API endpoints: `GET /api/v1/history`, `POST /api/v1/reports/false-positive`, `GET /api/v1/overrides`, `POST /api/v1/overrides`, and `DELETE /api/v1/overrides/{override_id}`.
- Day 2 evaluation & error analysis script (`ml/training/evaluate.py`), reports (`ml/evaluation/day2_evaluation_report.md`, `ml/evaluation/day2_metrics.json`), and saved XGBoost candidate artifact (`ml/artifacts/model_xgboost_v2.joblib`).
- Added Redis 7 service to `docker-compose.yml` and expanded pytest suite to 37 tests including Alembic upgrade/downgrade verification.

## [1.0.0] - 2026-12-29 (Day 1 Foundation)
### Added
- Modular FastAPI backend (`api`, `core`, `services`, `models`, `schemas`, `database`).
- PostgreSQL-ready SQLAlchemy 2.0 `ScanLog` model and lazy session factory.
- Dataset loader pipeline supporting PhishTank CSV, OpenPhish plain-text feeds, benign top-sites CSV/TXT, and generic labeled CSVs with normalization, deduplication, label validation, and provenance manifests.
- Offline-only URL feature extractor (34 numerical features) including entropy, punycode, IP detection (IPv4/IPv6/decimal/hex), TLD checks, suspicious token counts, and Levenshtein brand-lookalike similarity with homoglyph folding.
- Training & evaluation pipeline comparing Random Forest (baseline) and HistGradientBoostingClassifier (candidate) with leakage-aware `StratifiedGroupKFold` splitting, stratified CV, joblib model export, JSON metrics, and Markdown evaluation reports.
- FastAPI endpoints: `POST /api/v1/scan`, `GET /health`, and `GET /api/v1/model/metrics`.
- Pytest unit and API integration tests covering URL parsing, feature extraction, dataset loading, model loading, and endpoint validation.
- Placeholder structure for `extension/` and `admin/src/` and `docker-compose.yml` for PostgreSQL.
