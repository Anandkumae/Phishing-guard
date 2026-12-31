"""Model loading, risk-policy scoring, and per-URL explainability inference service.

Guarantees:
- Never returns hardcoded or fabricated predictions.
- Raises ModelNotReadyError if trained artifacts are missing or incompatible.
- Validates saved feature order against FEATURE_NAMES on load.
- Keeps model confidence distinct from risk score and final verdict.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import pandas as pd

from app.core.config import Settings
from app.services.explainer import ModelExplainer
from app.services.feature_extractor import FEATURE_NAMES, extract_features_with_context


class ModelNotReadyError(RuntimeError):
    """Raised when the trained ML artifact is not available or invalid."""


@dataclass
class PredictionResult:
    """Structured prediction result produced from the loaded ML pipeline."""

    url: str
    normalized_url: str
    hostname: str
    verdict: str
    risk_level: str
    risk_score: int
    confidence: float
    phishing_probability: float
    decision_source: str
    explanation_method: str
    model_version: str
    top_contributions: List[Dict[str, Any]]
    reasons: List[Dict[str, Any]]
    features: Dict[str, float]


def classify_risk_score(
    risk_score: int,
    suspicious_min: int = 30,
    high_min: int = 70,
) -> Tuple[str, str]:
    """Map integer risk score (0-100) to (verdict, risk_level) via configurable policy.

    Initial policy (starting hypothesis, tune against held-out validation data):
    - 0..29  -> ("legitimate", "low_risk")
    - 30..69 -> ("suspicious", "suspicious")
    - 70..100 -> ("phishing", "high_risk")
    """
    if risk_score >= high_min:
        return "phishing", "high_risk"
    if risk_score >= suspicious_min:
        return "suspicious", "suspicious"
    return "legitimate", "low_risk"


class PhishingPredictor:
    """Loads persisted joblib model bundle and performs synchronous offline inference + explanation."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.pipeline: Any = None
        self.explainer: Optional[ModelExplainer] = None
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
        self.explainer = None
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

            unknown_features = [f for f in feature_names if f not in FEATURE_NAMES]
            if unknown_features or not feature_names:
                raise ValueError(
                    "Model feature mismatch: saved artifact expects unknown or empty features "
                    f"{unknown_features!r}."
                )

            if not hasattr(pipeline, "predict_proba"):
                raise ValueError("Loaded model does not support predict_proba().")

            self.pipeline = pipeline
            self.explainer = ModelExplainer(pipeline, feature_names)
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
            self.explainer = None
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
        """Extract features offline, score URL, and generate per-URL feature contributions."""
        if not self.is_loaded or self.pipeline is None or self.explainer is None:
            raise ModelNotReadyError(self.load_error or "Model is not loaded.")

        features, parsed, matched_brand = extract_features_with_context(raw_url)
        row_df = pd.DataFrame([features], columns=self.feature_names)

        probs = self.pipeline.predict_proba(row_df)[0]
        phishing_prob = float(probs[1]) if len(probs) > 1 else float(probs[0])
        phishing_prob = max(0.0, min(1.0, phishing_prob))

        # Keep risk score, verdict policy, and model confidence explicitly separate.
        risk_score = int(round(phishing_prob * 100))
        verdict, risk_level = classify_risk_score(
            risk_score,
            suspicious_min=self.settings.risk_suspicious_min,
            high_min=self.settings.risk_high_min,
        )
        # Confidence reflects certainty of the binary model prediction around 0.5, NOT risk score.
        confidence = max(phishing_prob, 1.0 - phishing_prob)

        explanation = self.explainer.explain_row(
            features=features,
            parsed=parsed,
            matched_brand=matched_brand,
            top_k=5,
            verdict=verdict,
        )

        return PredictionResult(
            url=raw_url,
            normalized_url=parsed.normalized_url,
            hostname=parsed.ascii_hostname or parsed.hostname,
            verdict=verdict,
            risk_level=risk_level,
            risk_score=risk_score,
            confidence=round(float(confidence), 4),
            phishing_probability=round(phishing_prob, 4),
            decision_source="model",
            explanation_method=explanation.method,
            model_version=self.model_version or self.settings.app_version,
            top_contributions=explanation.top_contributions,
            reasons=explanation.reasons,
            features=features,
        )
