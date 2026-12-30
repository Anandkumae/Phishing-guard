"""Model loading and offline phishing prediction service.

Guarantees:
- Never returns hardcoded or fabricated predictions.
- Raises ModelNotReadyError if trained artifacts are missing or incompatible.
- Validates saved feature order against FEATURE_NAMES on load.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import pandas as pd

from app.core.config import Settings
from app.services.feature_extractor import (
    FEATURE_NAMES,
    explain_features,
    extract_features_with_context,
)


class ModelNotReadyError(RuntimeError):
    """Raised when the trained ML artifact is not available or invalid."""


@dataclass
class PredictionResult:
    """Structured prediction result produced from the loaded ML pipeline."""

    url: str
    normalized_url: str
    verdict: str
    risk_score: int
    confidence: float
    phishing_probability: float
    model_version: str
    reasons: List[str]
    features: Dict[str, float]


class PhishingPredictor:
    """Loads persisted joblib model bundle and performs synchronous offline inference."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.pipeline: Any = None
        self.model_name: Optional[str] = None
        self.model_version: Optional[str] = None
        self.feature_names: List[str] = list(FEATURE_NAMES)
        self.threshold: float = settings.phishing_threshold
        self.metadata: Dict[str, Any] = {}
        self.metrics: Optional[Dict[str, Any]] = None
        self.load_error: Optional[str] = None

    @property
    def is_loaded(self) -> bool:
        return self.pipeline is not None

    def load(self) -> bool:
        """Attempt to load model, metadata, and evaluation metrics from disk."""
        self.pipeline = None
        self.load_error = None

        model_path: Path = self.settings.model_path
        if not model_path.exists():
            self.load_error = f"Model artifact not found at {model_path}. Run training first."
            return False

        try:
            bundle = joblib.load(model_path)
            if isinstance(bundle, dict) and "pipeline" in bundle:
                pipeline = bundle["pipeline"]
                feature_names = list(bundle.get("feature_names", FEATURE_NAMES))
                model_name = str(bundle.get("model_name", "unknown"))
                model_version = str(bundle.get("model_version", self.settings.app_version))
                threshold = float(bundle.get("threshold", self.settings.phishing_threshold))
            else:
                # Support plain scikit-learn estimator/pipeline files with companion metadata.
                pipeline = bundle
                feature_names = list(FEATURE_NAMES)
                model_name = type(bundle).__name__
                model_version = self.settings.app_version
                threshold = self.settings.phishing_threshold

            if self.settings.metadata_path.exists():
                self.metadata = json.loads(self.settings.metadata_path.read_text(encoding="utf-8"))
                feature_names = list(self.metadata.get("feature_names", feature_names))
                model_name = str(self.metadata.get("model_name", model_name))
                model_version = str(self.metadata.get("model_version", model_version))

            if feature_names != FEATURE_NAMES:
                raise ValueError(
                    "Model feature mismatch: saved artifact expects "
                    f"{len(feature_names)} features in a different order than current extractor ({len(FEATURE_NAMES)})."
                )

            if not hasattr(pipeline, "predict_proba"):
                raise ValueError("Loaded model does not support predict_proba().")

            self.pipeline = pipeline
            self.feature_names = feature_names
            self.model_name = model_name
            self.model_version = model_version
            self.threshold = threshold

            if self.settings.metrics_path.exists():
                self.metrics = json.loads(self.settings.metrics_path.read_text(encoding="utf-8"))
            else:
                self.metrics = None

            return True
        except Exception as exc:  # noqa: BLE001
            self.pipeline = None
            self.load_error = f"Failed to load model artifact: {exc}"
            return False

    def get_metrics(self) -> Dict[str, Any]:
        """Return actual persisted evaluation metrics or raise ModelNotReadyError."""
        if self.metrics is not None:
            return self.metrics
        if self.settings.metrics_path.exists():
            self.metrics = json.loads(self.settings.metrics_path.read_text(encoding="utf-8"))
            return self.metrics
        raise ModelNotReadyError(
            f"Evaluation metrics not found at {self.settings.metrics_path}. Run training first."
        )

    def predict(self, raw_url: str) -> PredictionResult:
        """Extract features offline and score URL using the trained ML pipeline."""
        if not self.is_loaded or self.pipeline is None:
            raise ModelNotReadyError(self.load_error or "Model is not loaded.")

        features, parsed, matched_brand = extract_features_with_context(raw_url)
        row_df = pd.DataFrame([features], columns=self.feature_names)

        probs = self.pipeline.predict_proba(row_df)[0]
        phishing_prob = float(probs[1]) if len(probs) > 1 else float(probs[0])
        phishing_prob = max(0.0, min(1.0, phishing_prob))

        risk_score = int(round(phishing_prob * 100))
        if phishing_prob >= self.threshold:
            verdict = "phishing"
            confidence = phishing_prob
        elif phishing_prob >= min(self.settings.suspicious_threshold, self.threshold - 0.01):
            verdict = "suspicious"
            confidence = max(phishing_prob, 1.0 - phishing_prob)
        else:
            verdict = "legitimate"
            confidence = 1.0 - phishing_prob

        reasons = explain_features(features, parsed, matched_brand=matched_brand)
        return PredictionResult(
            url=raw_url,
            normalized_url=parsed.normalized_url,
            verdict=verdict,
            risk_score=risk_score,
            confidence=round(float(confidence), 4),
            phishing_probability=round(phishing_prob, 4),
            model_version=self.model_version or self.settings.app_version,
            reasons=reasons,
            features=features,
        )
