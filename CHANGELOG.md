# Changelog

All notable changes to Phishing Guard will be documented in this file.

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
