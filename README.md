# Phishing Guard

Offline ML-based phishing URL detection service with per-URL explainability, anti-spoofing allowlist/blocklist overrides, Redis caching, PostgreSQL persistence, and Alembic migrations.

> **Safety & Privacy Notice:** The dataset loaders, feature extractor, and inference API never visit, resolve, or probe live phishing URLs. Query parameters and fragments are stripped before saving `scan_history` and `false_positive_reports`.

## Current Status (Day 1–3)

- **Active Model:** `hgb_scheme_agnostic_32` (`v2.0.0`) — 32 scheme-agnostic offline lexical/structural features trained on **76,815 deduplicated public URLs** across **25,514 registrable domains** (0 train/test domain overlap).
- **Held-Out Metrics:** Accuracy `0.9464` · Precision `0.9563` · Recall `0.9327` · F1 `0.9444` · ROC-AUC `0.9873` · PR-AUC `0.9882` · 5-Fold CV F1 `0.9166 ± 0.0344`.
- **Explainability:** Per-prediction additive feature contributions (`xgboost_treeshap`, automatic `shap.TreeExplainer` when `shap` is installed, or exact tree-path Saabas decomposition for `HistGradientBoostingClassifier` / `RandomForestClassifier`) translated into plain-English reasons.
- **Admin API:** PBKDF2 admin passwords, short-lived signed bearer tokens, role checks, audit-logged password changes/overrides/report review/model activation, real scan aggregates and model registry.
- **Extension:** Manifest V3 click interception, warning page with model explanations, false-positive reports, and dynamic block rules for persisted blocklist domains.
- **Admin console:** React/Vite workspace with an API-backed overview and URL scanner, history, threat domains, overrides, false-positive review, model metrics/versions, staged retraining, and persisted light/dark themes.

## Project Structure

```text
phishing-guard/
├── backend/
│   ├── alembic/                        # Alembic environment and schema migrations
│   ├── alembic.ini                     # PostgreSQL-ready Alembic config (port 5435)
│   ├── app/
│   │   ├── main.py                     # FastAPI factory, lifespan loader, error handlers
│   │   ├── api/routes.py               # Scan, history, reports, overrides, admin and extension APIs
│   │   ├── core/config.py              # Pydantic Settings (DB, Redis, thresholds, CORS)
│   │   ├── core/security.py            # URL sanitization, redaction, password and token helpers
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
│   │       ├── predictor.py            # Joblib loader, risk policy & confidence separation
│   │       └── login_throttle.py        # Hashed account/IP login counters and retry windows
│   ├── tests/                          # Backend unit and integration suite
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
├── extension/                          # Manifest V3 extension (load unpacked in Chrome)
├── admin/                              # React + Vite admin console
│   └── src/
│       ├── components/AppLayout.jsx    # Shared navigation, page header, and responsive shell
│       ├── pages/                      # URL scanner and workspace settings
│       ├── services/api.js             # FastAPI client and bearer-token header handling
│       └── styles/                     # Shared variables, layout, components, pages, tables, responsive rules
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
$env:ADMIN_TOKEN_SECRET = (python -c "import secrets; print(secrets.token_urlsafe(48))")
Set-Location backend
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

> **Note:** `ml/datasets/*.csv`, `ml/datasets/*.txt`, and `ml/artifacts/*.joblib` are gitignored. Place approved datasets in `ml/datasets/`. On a fresh clone, use `python -m ml.training.train` once to create the first active model; subsequent `retrain_v2` runs only create candidates and do not replace the active model.

### Admin account and console

After applying migrations, create an administrator explicitly; there is no public registration endpoint and no built-in username or password. Choose a username, email, and unique password of at least 12 characters:

```powershell
# From phishing-guard/backend/
$env:ADMIN_EMAIL = "your-admin@example.invalid"
$env:ADMIN_USERNAME = "choose-a-username"
$env:ADMIN_PASSWORD = "replace-with-a-unique-password"
python -m app.core.create_admin

# In a second terminal, from phishing-guard/admin/
npm install
npm run dev
```

Open the Vite URL (normally `http://127.0.0.1:5173`) and sign in. Set `VITE_API_BASE_URL` before starting Vite if the API is not at `http://127.0.0.1:8000`. Configure the same `ADMIN_TOKEN_SECRET` for the API process that serves the dashboard. The dashboard stores its short-lived bearer token in `sessionStorage`. The email, username, and password above are placeholders; use private values through environment variables and never commit real credentials.

To change the signed-in administrator's password, open **Settings → Account security**, enter the current password, then enter and confirm a new password of at least 12 characters. A successful change signs out that browser tab; sign in again with the new password. Other already-issued bearer tokens remain usable until they expire (eight hours by default). To sign out without changing the password, use **Sign out** in the sidebar or **Settings → Session and API**.

### Chrome extension

In Chrome, open `chrome://extensions`, enable Developer mode, select **Load unpacked**, and choose the `extension/` folder. The extension's initial API origin is `http://127.0.0.1:8000`; change it in the popup for another backend (Chrome will request permission for that origin). Site access is needed to inspect clicked links; the content script reads only the clicked anchor and does not enumerate browsing history. A selected URL is sent to the configured backend for analysis; the extension does not request the destination site.

**Coverage limitation:** click interception pauses ordinary link clicks and common new-tab clicks, and Manifest V3 `declarativeNetRequest` blocks domains already returned by the backend blocklist after its refresh. MV3 does not let this extension synchronously hold every top-level navigation: address-bar/bookmark navigations, script-driven navigations, some frame targets, and redirects after a click are not guaranteed to be checked before the destination is requested. The extension does not claim complete browser protection. A failed scan blocks the intercepted click and presents an explicit error with a user-controlled continue option.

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
| `GET` | `/api/v1/history` | Admin-authenticated, paginated, query-redacted scan history |
| `POST` | `/api/v1/reports/false-positive` | Submit user false-positive/negative feedback (URL redacted) |
| `POST` | `/api/v1/admin/login` | Authenticate administrator and issue short-lived bearer token |
| `PATCH` | `/api/v1/admin/password` | Change the authenticated admin password after verifying the current password; records an audit event |
| `GET` | `/api/v1/overrides` | Admin-authenticated allowlist/blocklist rules |
| `POST` | `/api/v1/overrides` | Admin create/update override, audit log & invalidate domain cache |
| `DELETE` | `/api/v1/overrides/{override_id}` | Admin delete override, audit log & invalidate domain cache |
| `GET` | `/api/v1/admin/overview` | Real scan totals and 14-day trend |
| `GET` | `/api/v1/admin/flagged-domains` | Paginated suspicious/phishing domain aggregates |
| `GET` | `/api/v1/admin/reports` | Paginated false-positive reports for review |
| `PATCH` | `/api/v1/admin/reports/{report_id}` | Resolve a report and append an audit event |
| `GET` | `/api/v1/admin/models` | Loaded model and registered model versions |
| `POST` | `/api/v1/admin/retraining` | Run local retraining and register an inactive candidate |
| `GET` | `/api/v1/admin/retraining` | Paginated durable retraining-job history |
| `POST` | `/api/v1/admin/models/{model_id}/activate` | Approve a candidate if held-out F1 and recall do not regress |
| `GET` | `/api/v1/extension/blocklist` | Active blocklist domains for DNR sync |

History, overrides, and `/api/v1/admin/*` require `Authorization: Bearer <token>` for a currently active user with the `admin` role. Admin passwords are hashed with PBKDF2-HMAC-SHA256; token signing requires a secret of at least 32 characters. Failed logins are limited to five per account and 20 per direct client IP in a 15-minute window; blocked requests include `Retry-After`. Account and IP identifiers are HMAC-hashed, and old counters are pruned after one day. The limiter intentionally uses the socket peer address rather than trusting arbitrary forwarded headers. Configure trusted-proxy handling at the deployment boundary if the service sits behind a reverse proxy. Use HTTPS and a secret manager outside local development.

The dashboard paginates scan history, flagged domains, and reports using server totals and stable offsets. Reports enter training only after an administrator accepts them with an explicit corrected `legitimate` or `phishing` label; raw user claims and unreviewed reports are not training labels. The retraining worker exports only redacted URLs and corrected labels to a temporary file, trains offline, and keeps each run's outputs isolated. Job state, audit entries, candidate registration, and failure details are persisted; a heartbeat supervisor resumes queued work and marks stale running work interrupted. Candidate activation is separate from training and checks held-out F1 and recall against the loaded model before swapping artifacts. Human review does not eliminate label bias or poisoning risk, so inspect candidate metrics and provenance before activation.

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
python -m ml.training.retrain_v2 --tranco-max-rows 10000 --cv-folds 5
```

`retrain_v2` writes an inactive, uniquely versioned candidate plus its evaluation report and dataset manifest. Each execution uses separate candidate-named outputs. Use the authenticated admin console to review and activate a registered candidate.

## Remaining limitations

- The extension does not preflight address-bar/bookmark visits, script-driven navigations, every frame target, or redirect destinations. Dynamic DNR rules cover known blocklist domains only; this is not complete browser protection.
- Chrome extension navigation flows have not been exercised in a live Chrome profile in this environment. The extension scripts and Manifest V3 JSON were syntax-validated.
- Analyst-approved labels are incorporated into retraining, but they are not independently verified ground truth. Review candidate provenance and held-out metrics before activation.
- The login limiter applies to the direct socket peer IP. If the API is reverse-proxied, set up trusted proxy address handling before relying on IP-based limits.
