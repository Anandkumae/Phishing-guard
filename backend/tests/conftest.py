"""Pytest configuration and shared fixtures for backend tests."""

import json
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent
for path in (str(BACKEND_DIR), str(PROJECT_ROOT)):
    if path not in sys.path:
        sys.path.insert(0, path)

from app.core.config import Settings  # noqa: E402
from app.services.feature_extractor import FEATURE_NAMES  # noqa: E402


@pytest.fixture()
def temp_settings_with_model(tmp_path: Path) -> Settings:
    """Create isolated Settings pointing to a minimal fitted sklearn pipeline for unit tests only."""
    model_path = tmp_path / "model.joblib"
    metadata_path = tmp_path / "model_metadata.json"
    metrics_path = tmp_path / "metrics.json"

    rng = np.random.default_rng(0)
    X_unit = pd.DataFrame(rng.normal(size=(20, len(FEATURE_NAMES))), columns=FEATURE_NAMES)
    y_unit = np.array([0] * 10 + [1] * 10)
    pipeline = Pipeline([("classifier", RandomForestClassifier(n_estimators=5, random_state=0))])
    pipeline.fit(X_unit, y_unit)

    joblib.dump(
        {
            "pipeline": pipeline,
            "model_name": "unit_test_rf",
            "model_version": "test-0.0.1",
            "feature_names": FEATURE_NAMES,
            "threshold": 0.5,
            "trained_at": "2026-12-29T00:00:00+00:00",
        },
        model_path,
    )
    metadata_path.write_text(
        json.dumps(
            {
                "model_name": "unit_test_rf",
                "model_version": "test-0.0.1",
                "feature_names": FEATURE_NAMES,
            }
        ),
        encoding="utf-8",
    )
    metrics_path.write_text(
        json.dumps(
            {
                "selected_model": "unit_test_rf",
                "model_version": "test-0.0.1",
                "trained_at": "2026-12-29T00:00:00+00:00",
                "feature_count": len(FEATURE_NAMES),
                "split_strategy": "unit_test_fixture",
                "test_metrics": {
                    "accuracy": 0.5,
                    "precision": 0.5,
                    "recall": 0.5,
                    "f1_score": 0.5,
                    "roc_auc": 0.5,
                    "confusion_matrix": [[1, 1], [1, 1]],
                },
                "cross_validation": {"folds": 0},
                "dataset_summary": {"final_records": 20},
                "all_models": {},
            }
        ),
        encoding="utf-8",
    )

    return Settings(
        model_path=model_path,
        metadata_path=metadata_path,
        metrics_path=metrics_path,
        enable_db_logging=False,
    )


@pytest.fixture()
def temp_settings_missing_model(tmp_path: Path) -> Settings:
    """Create isolated Settings pointing to nonexistent ML artifacts."""
    return Settings(
        model_path=tmp_path / "missing.joblib",
        metadata_path=tmp_path / "missing_meta.json",
        metrics_path=tmp_path / "missing_metrics.json",
        enable_db_logging=False,
    )
