# Phishing Guard

Offline ML-based phishing URL detection service with per-URL explainability, anti-spoofing allowlist/blocklist overrides, Redis caching, PostgreSQL persistence, and Alembic migrations.

> **Safety & Privacy Notice:** The dataset loaders, feature extractor, and inference API never visit, resolve, or probe live phishing URLs. Query parameters and fragments are stripped before saving `scan_history` and `false_positive_reports`.

## Current Status (Day 1 + Day 2 + v2.0.0 Model)

- **Active Model:** `hgb_scheme_agnostic_32` (`v2.0.0`) — 32 scheme-agnostic offline lexical/structural features trained on **76,815 deduplicated public URLs** across **25,514 registrable domains** (0 train/test domain overlap).
- **Held-Out Metrics:** Accuracy `0.9464` · Precision `0.9563` · Recall `0.9327` · F1 `0.9444` · ROC-AUC `0.9873` · PR-AUC `0.9882` · 5-Fold CV F1 `0.9166 ± 0.0344`.
- **Explainability:** Per-prediction additive feature contributions (`xgboost_treeshap`, automatic `shap.TreeExplainer` when `shap` is installed, or exact tree-path Saabas decomposition for `HistGradientBoostingClassifier` / `RandomForestClassifier`) translated into plain-English reasons.
- **Tests:** `37` passing pytest unit & integration tests.

## Project Structure

```text
phishing-guard/
├── backend/
│   ├── alembic/                        # Alembic env & Day 2 schema migration
│   ├── alembic.ini                     # PostgreSQL-ready Alembic config (port 5435)
│   ├── app/
│   │   ├── main.py                     # FastAPI factory, lifespan loader, error handlers
│   │   ├── api/routes.py               # Scan, history, reports, overrides, metrics & health
│   │   ├── core/config.py              # Pydantic Settings (DB, Redis, thresholds, CORS)
│   │   ├── core/security.py            # URL sanitization, redaction, SHA-256 & API key check
│   │   ├── database/session.py         # SQLAlchemy 2.0 engine & session factory
│   │   ├── models/
│   │   │   ├── entities.py             # users, scan_history, domain_overrides, reports, models, audit_logs
│   │   │   └── scan_log.py             # Legacy Day 1 table
│   │   ├── schemas/scan.py             # Pydantic v2 request/response/error schemas
│   │   └── services/
│   │       ├── feature_extractor.py    # 34 pure-offline URL features (32 used in v2.0.0)
│   │       ├── explainer.py            # Per-URL TreeSHAP / Saabas -> plain-English reasons
│   │       ├── overrides.py            # Exact & opt-in safe subdomain allow/block service
│   │       ├── cache.py                # Redis caching (TTL, domain & model invalidation)
│   │       └── predictor.py            # Joblib loader, risk policy & confidence separation
│   ├── tests/                          # Day 1 + Day 2 pytest suite (37 tests)
│   └── requirements.txt
├── ml/
│   ├── datasets/                       # Public feeds (gitignored; never visited live)
│   ├── notebooks/
│   ├── training/
│   │   ├── dataset_loader.py           # PhishTank, OpenPhish, top-sites & generic CSV loaders
│   │   ├── train.py                    # Baseline RF vs HistGradientBoosting trainer
│   │   ├── evaluate.py                 # Error analysis, threshold sweep & Day 2 report
│   │   └── retrain_v2.py               # Full-URL benign retraining & ablation pipeline
│   ├── artifacts/                      # model.joblib (gitignored) & model_metadata.json
│   └── evaluation/                     # metrics*.json & evaluation_report*.md
├── extension/                          # Placeholder for browser extension phase (Day 3)
├── admin/src/                          # Placeholder for admin console phase (Day 3)
├── docker-compose.yml                  # PostgreSQL 16 (5435) & Redis 7 (6381)
├── pyrefly.toml                        # Relative import roots for Pyrefly
├── pyrightconfig.json                  # Relative import roots for Pyright/Pylance
├── README.md
└── CHANGELOG.md
```

## Windows PowerShell Quick Start

```powershell
# From the repository root (phishing-guard/)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt

# 1. Start PostgreSQL 16 (host port 5435) and Redis 7 (host port 6381)
#    Override ports if needed with $env:POSTGRES_PORT / $env:REDIS_PORT
docker compose up -d postgres redis

# 2. Apply database migrations
Set-Location backend
python -m alembic upgrade head
Set-Location ..

# 3. Run all unit and integration tests
python -m pytest backend\tests -v

# 4. Start FastAPI server (Swagger UI: http://127.0.0.1:8000/docs)
$env:ENABLE_DB_LOGGING = "true"
$env:DATABASE_URL = "postgresql+psycopg2://phishing_guard:phishing_guard@localhost:5435/phishing_guard"
$env:REDIS_URL = "redis://localhost:6381/0"
Set-Location backend
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

> **Note:** `ml/datasets/*.csv`, `ml/datasets/*.txt`, and `ml/artifacts/*.joblib` are gitignored. Place public feeds in `ml/datasets/` and run `python -m ml.training.retrain_v2 --promote` (or `python -m ml.training.train`) before starting the API on a fresh clone.

## Prediction Pipeline (`POST /api/v1/scan`)

1. **Validate URL** (length, whitespace, control characters).
2. **Normalize URL & hostname** offline (lowercase, strip fragment, IDNA/punycode).
3. **Check domain override** (exact match first; opt-in `include_subdomains` with strict dot boundary; ignores expired rules).
4. **Check Redis cache** (`scan:{model_version}:{sha256(normalized_url)}`, default TTL `300s`).
5. **Run ML model & explainer** (32 scheme-agnostic features → `risk_score` 0–100, `risk_level` policy, separate `confidence`, and per-URL plain-English reasons).
6. **Cache & persist** (write Redis entry with hostname index for invalidation; store redacted URL in PostgreSQL `scan_history`).
7. **Return response.**

## API Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/health` | Service status, loaded model metadata, DB & Redis health |
| `GET` | `/api/v1/model/metrics` | Persisted evaluation metrics for active model |
| `POST` | `/api/v1/scan` | Offline URL scan with risk policy, confidence & explanations |
| `GET` | `/api/v1/history` | Paginated, query-redacted scan history |
| `POST` | `/api/v1/reports/false-positive` | Submit user false-positive/negative feedback (URL redacted) |
| `GET` | `/api/v1/overrides` | List active allowlist/blocklist domain overrides |
| `POST` | `/api/v1/overrides` | Create/update override, audit log & invalidate domain cache |
| `DELETE` | `/api/v1/overrides/{override_id}` | Delete override, audit log & invalidate domain cache |

Example scan request:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/scan `
  -ContentType "application/json" `
  -Body '{"url": "https://example.com"}'
```

## Risk Score Policy (Starting Thresholds)

| Risk Score | `risk_level` | `verdict` |
| --- | --- | --- |
| `0–29` | `low_risk` | `legitimate` |
| `30–69` | `suspicious` | `suspicious` |
| `70–100` | `high_risk` | `phishing` |

`confidence` (`max(p, 1 - p)`) measures model certainty and is kept explicitly separate from `risk_score` and `verdict`.

## Retraining & Evaluation Commands

```powershell
# From phishing-guard/
python -m ml.training.train --benign-max-rows 40000 --cv-folds 5
python -m ml.training.evaluate
python -m ml.training.retrain_v2 --tranco-max-rows 10000 --cv-folds 5 --promote
```
