"""Unit tests for model artifact loading and error handling."""

import json
from pathlib import Path

import joblib
import pytest

from app.core.config import Settings
from app.services.predictor import ModelNotReadyError, PhishingPredictor


def test_missing_artifact_sets_load_error(temp_settings_missing_model: Settings) -> None:
    predictor = PhishingPredictor(temp_settings_missing_model)
    assert predictor.load() is False
    assert predictor.is_loaded is False
    assert predictor.load_error is not None

    with pytest.raises(ModelNotReadyError):
        predictor.predict("https://example.com")
    with pytest.raises(ModelNotReadyError):
        predictor.get_metrics()


def test_valid_model_loads_and_predicts(temp_settings_with_model: Settings) -> None:
    predictor = PhishingPredictor(temp_settings_with_model)
    assert predictor.load() is True
    assert predictor.is_loaded is True
    assert predictor.model_name == "unit_test_rf"

    result = predictor.predict("https://example.com/docs")
    assert result.verdict in {"legitimate", "suspicious", "phishing"}
    assert 0 <= result.risk_score <= 100
    assert 0.0 <= result.confidence <= 1.0
    assert 0.0 <= result.phishing_probability <= 1.0
    assert result.model_version == "test-0.0.1"
    assert isinstance(result.reasons, list) and len(result.reasons) >= 1


def test_feature_order_mismatch_is_rejected(tmp_path: Path) -> None:
    model_path = tmp_path / "bad_model.joblib"
    metadata_path = tmp_path / "bad_meta.json"
    joblib.dump({"pipeline": object(), "feature_names": ["wrong_feature"]}, model_path)
    metadata_path.write_text(
        json.dumps({"model_name": "bad", "feature_names": ["wrong_feature"]}),
        encoding="utf-8",
    )
    settings = Settings(
        model_path=model_path,
        metadata_path=metadata_path,
        metrics_path=tmp_path / "none.json",
    )
    predictor = PhishingPredictor(settings)
    assert predictor.load() is False
    assert "mismatch" in (predictor.load_error or "").lower()
