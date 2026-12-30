# Phishing Guard — Day 1 Foundation

Offline ML-based phishing URL detection backend built with **FastAPI**, **Scikit-learn**, **Pandas/NumPy**, **Joblib**, **SQLAlchemy (PostgreSQL-ready)**, and **Pytest**.

> **Safety notice:** The dataset loader and feature extractor never visit, resolve, or probe live phishing URLs. All analysis is strictly offline.

## Project Structure

```text
phishing-guard/
├── backend/
│   ├── app/
│   │   ├── main.py                     # FastAPI factory, lifespan loader, error handlers
│   │   ├── api/routes.py               # POST /api/v1/scan, GET /health, GET /api/v1/model/metrics
│   │   ├── core/config.py              # Pydantic Settings (PostgreSQL-ready env config)
│   │   ├── core/security.py            # Input sanitization, SHA-256 hashing, API key placeholder
│   │   ├── database/session.py         # Lazy SQLAlchemy 2.0 session & engine setup
│   │   ├── models/scan_log.py          # PostgreSQL-ready ScanLog ORM model
│   │   ├── schemas/scan.py             # Pydantic v2 request/response/error schemas
│   │   └── services/
│   │       ├── feature_extractor.py    # 34 pure-offline URL features + grounded explanations
│   │       └── predictor.py            # Joblib model loader & inference service
│   ├── tests/                          # Unit & API integration tests (pytest)
│   └── requirements.txt
├── ml/
│   ├── datasets/                       # Public dataset feed files (never visited live)
│   ├── notebooks/
│   ├── training/
│   │   ├── dataset_loader.py           # PhishTank, OpenPhish, top-sites & generic CSV loaders
│   │   └── train.py                    # RF vs HistGradientBoosting training & report generator
│   ├── artifacts/                      # model.joblib & model_metadata.json
│   └── evaluation/                     # metrics.json & evaluation_report.md
├── extension/                          # Placeholder for browser extension phase
├── admin/src/                          # Placeholder for admin console phase
├── docker-compose.yml                  # Local PostgreSQL 16 service
├── README.md
└── CHANGELOG.md
```

## Windows PowerShell Quick Start

```powershell
# From the repository root (phishing-guard/)
# Activate your virtual environment (or use your local Python interpreter)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt

# Train models from public datasets placed in ml\datasets\
python -m ml.training.train --benign-max-rows 2000

# Run tests
python -m pytest backend\tests -v

# Start FastAPI server
Set-Location backend
python -m uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

## API Endpoints

- `GET /health` — Service status and model readiness
- `GET /api/v1/model/metrics` — Actual evaluation metrics from training
- `POST /api/v1/scan` — Offline ML scan returning verdict, `risk_score`, `confidence`, `phishing_probability`, `model_version`, `reasons`, and extracted `features`

Example request:

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/v1/scan `
  -ContentType "application/json" `
  -Body '{"url": "https://example.com"}'
```

## Optional PostgreSQL Setup

```powershell
docker compose up -d postgres
$env:ENABLE_DB_LOGGING = "true"
$env:DATABASE_URL = "postgresql+psycopg2://phishing_guard:phishing_guard@localhost:5432/phishing_guard"
```
