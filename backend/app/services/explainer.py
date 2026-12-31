"""Per-prediction model explainability turning feature contributions into plain English.

Supports (in priority order):
1. Native exact TreeSHAP via XGBoost `pred_contribs=True` (when model is XGBClassifier / Booster).
2. SHAP `TreeExplainer` automatically if the `shap` package is installed.
3. Exact additive tree-path (Saabas) decomposition for scikit-learn
   `HistGradientBoostingClassifier` (verified `base + sum(contributions) == raw_logit`)
   and `RandomForestClassifier`.

Every explanation is computed from the actual model prediction for that specific URL —
never global feature importance and never hardcoded static text.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from app.services.feature_extractor import ParsedURL

# Human-friendly plain-English reason templates keyed by feature name and direction.
_INCREASE_RISK_TEMPLATES: Dict[str, str] = {
    "brand_similarity_risk": "The domain resembles a known brand.",
    "brand_exact_in_subdomain": "A known brand name appears in the subdomain of a different domain.",
    "brand_min_edit_distance": "The domain spelling is very close to a known brand.",
    "brand_max_similarity": "The domain has high character similarity to a targeted brand.",
    "url_entropy": "The URL contains an unusually random-looking character pattern.",
    "hostname_entropy": "The hostname looks unusually random or algorithmically generated.",
    "suspicious_token_count": "The URL contains suspicious account or verification keywords.",
    "has_ip": "The URL uses a raw or obfuscated IP address instead of a domain name.",
    "has_at_symbol": "The URL contains an '@' symbol that can obscure the true destination.",
    "has_punycode": "The hostname uses punycode (xn--) encoding often seen in homograph attacks.",
    "has_non_ascii": "The URL contains non-ASCII characters that may mimic familiar letters.",
    "tld_is_suspicious": "The URL uses a top-level domain frequently abused in phishing campaigns.",
    "tld_is_common_legit": "The top-level domain contributed to higher phishing risk in this pattern.",
    "subdomain_count": "The URL contains more nested subdomains than typical legitimate sites.",
    "path_length": "The URL path length increased the phishing risk score for this model.",
    "path_depth": "The URL has a deeper path structure associated with phishing links in training.",
    "url_length": "The overall URL length increased the predicted phishing risk.",
    "hostname_length": "The hostname length is unusual compared to typical benign domains.",
    "query_length": "The query string is unusually long.",
    "query_param_count": "The URL carries many query parameters.",
    "dot_count": "The URL contains a high number of dots.",
    "hyphen_count": "The hostname contains multiple hyphens, a common spoofing pattern.",
    "digit_count": "The URL contains an unusually high number of digits.",
    "digit_ratio": "A relatively large share of the URL consists of digits.",
    "has_http": "The URL uses unencrypted HTTP.",
    "has_https": "HTTPS alone did not offset other risky URL patterns in this prediction.",
    "has_double_slash_in_path": "The path contains an extra '//' sequence often used in redirects.",
    "has_port": "The URL explicitly specifies a network port.",
    "non_standard_port": "The URL uses a non-standard or invalid network port.",
    "special_char_count": "The URL contains an elevated number of special characters.",
    "is_url_shortener": "The URL uses a shortening service that hides the true destination.",
    "longest_token_length": "The URL contains an unusually long continuous token.",
    "has_prefix_suffix_hyphen_in_domain": "The domain name uses hyphens to combine words.",
    "tld_length": "The top-level domain length increased the predicted risk.",
}

_REDUCE_RISK_TEMPLATES: Dict[str, str] = {
    "brand_similarity_risk": "No suspicious brand-like domain spelling was detected.",
    "brand_exact_in_subdomain": "No brand impersonation pattern appears in the subdomain.",
    "brand_min_edit_distance": "The domain spelling does not closely mimic a targeted brand.",
    "brand_max_similarity": "The domain has low similarity to commonly impersonated brands.",
    "url_entropy": "The URL character distribution looks normal and readable.",
    "hostname_entropy": "The hostname pattern looks typical of a legitimate domain.",
    "suspicious_token_count": "No phishing-related verification keywords were found.",
    "has_ip": "The URL uses a domain name rather than a raw IP address.",
    "has_at_symbol": "The URL does not contain an obfuscating '@' symbol.",
    "has_punycode": "No punycode encoding was detected in the hostname.",
    "has_non_ascii": "The URL uses standard ASCII characters only.",
    "tld_is_suspicious": "The top-level domain is not on the commonly abused TLD list.",
    "tld_is_common_legit": "The URL uses a common top-level domain (.com/.org/.net/.edu/.gov).",
    "subdomain_count": "The hostname has minimal or no nested subdomains.",
    "path_length": "The URL path is short or absent, lowering the predicted risk.",
    "path_depth": "The URL path nesting is shallow, lowering the predicted risk.",
    "url_length": "The overall URL length is short and typical of legitimate links.",
    "hostname_length": "The hostname length is typical of standard websites.",
    "query_length": "The URL has no lengthy query string.",
    "query_param_count": "The URL contains few or no query parameters.",
    "dot_count": "The number of dots in the URL is low and typical.",
    "hyphen_count": "The hostname has few or no hyphens.",
    "digit_count": "The URL contains few or no digits.",
    "digit_ratio": "The proportion of digits in the URL is low.",
    "has_https": "The URL uses HTTPS transport.",
    "has_http": "The URL does not use plain unencrypted HTTP.",
    "has_double_slash_in_path": "No extra '//' redirect pattern appears in the path.",
    "has_port": "No explicit port override is present.",
    "non_standard_port": "No non-standard network port is used.",
    "special_char_count": "The URL contains few special characters.",
    "is_url_shortener": "The URL is not masked behind a known link shortener.",
    "longest_token_length": "All URL tokens are of normal length.",
    "has_prefix_suffix_hyphen_in_domain": "The domain label does not use hyphenated word stuffing.",
    "tld_length": "The top-level domain length is typical.",
}


@dataclass(frozen=True)
class ExplanationResult:
    """Structured per-URL explanation produced from model-specific contributions."""

    method: str
    base_value: float
    prediction_raw_score: float
    contributions: Dict[str, float]
    top_contributions: List[Dict[str, Any]]
    reasons: List[Dict[str, Any]]


def _unwrap_pipeline(pipeline: Any) -> Tuple[Any, Optional[Any]]:
    """Extract (estimator, preprocessor_without_estimator) from a sklearn Pipeline."""
    if hasattr(pipeline, "named_steps") and "classifier" in pipeline.named_steps:
        clf = pipeline.named_steps["classifier"]
        steps = list(pipeline.named_steps.items())
        if len(steps) > 1:
            from sklearn.pipeline import Pipeline

            preprocessor = Pipeline(steps[:-1])
        else:
            preprocessor = None
        return clf, preprocessor
    return pipeline, None


def _saabas_hgb_contributions(clf: Any, x_row: np.ndarray) -> Tuple[float, np.ndarray]:
    """Compute exact additive tree-path (Saabas) log-odds contributions for HistGradientBoostingClassifier."""
    base_value = float(np.ravel(clf._baseline_prediction)[0])
    contribs = np.zeros(x_row.shape[0], dtype=np.float64)

    for stage in clf._predictors:
        # Binary classification stores one TreePredictor per boosting iteration.
        tree = stage[0]
        nodes = tree.nodes
        idx = 0
        while not nodes[idx]["is_leaf"]:
            f_idx = int(nodes[idx]["feature_idx"])
            val = x_row[f_idx]
            parent_val = float(nodes[idx]["value"])
            if np.isnan(val):
                go_left = bool(nodes[idx]["missing_go_to_left"])
            else:
                go_left = bool(val <= nodes[idx]["num_threshold"])
            nxt = int(nodes[idx]["left"]) if go_left else int(nodes[idx]["right"])
            child_val = float(nodes[nxt]["value"])
            contribs[f_idx] += child_val - parent_val
            idx = nxt

    return base_value, contribs


def _saabas_rf_contributions(clf: Any, x_row: np.ndarray) -> Tuple[float, np.ndarray]:
    """Compute exact additive tree-path probability contributions averaged across RandomForest trees."""
    n_features = x_row.shape[0]
    total_base = 0.0
    total_contribs = np.zeros(n_features, dtype=np.float64)
    n_trees = len(clf.estimators_)

    for est in clf.estimators_:
        tree = est.tree_
        values = tree.value
        # Probability of class 1 at each node
        node_totals = values[:, 0, :].sum(axis=1)
        probs = np.where(node_totals > 0, values[:, 0, 1] / node_totals, 0.5)
        total_base += float(probs[0])

        idx = 0
        while tree.feature[idx] >= 0:  # not a leaf
            f_idx = int(tree.feature[idx])
            threshold = float(tree.threshold[idx])
            parent_p = float(probs[idx])
            nxt = int(tree.children_left[idx]) if x_row[f_idx] <= threshold else int(tree.children_right[idx])
            total_contribs[f_idx] += float(probs[nxt]) - parent_p
            idx = nxt

    return total_base / max(n_trees, 1), total_contribs / max(n_trees, 1)


def _xgboost_treeshap_contributions(clf: Any, x_row_2d: np.ndarray) -> Tuple[float, np.ndarray]:
    """Compute exact native TreeSHAP contributions via XGBoost Booster.predict(pred_contribs=True)."""
    import xgboost as xgb

    booster = clf.get_booster() if hasattr(clf, "get_booster") else clf
    dmatrix = xgb.DMatrix(x_row_2d)
    raw = booster.predict(dmatrix, pred_contribs=True)[0]
    contribs = np.asarray(raw[:-1], dtype=np.float64)
    base_value = float(raw[-1])
    return base_value, contribs


def _try_shap_tree_explainer(clf: Any, x_row_2d: np.ndarray) -> Optional[Tuple[float, np.ndarray]]:
    """Use the `shap` library's TreeExplainer automatically when installed."""
    try:
        import shap  # type: ignore[import-not-found]
    except ImportError:
        return None

    explainer = shap.TreeExplainer(clf)
    shap_values = explainer.shap_values(x_row_2d)
    if isinstance(shap_values, list):
        arr = np.asarray(shap_values[-1][0], dtype=np.float64)
        exp_val = explainer.expected_value
        base = float(exp_val[-1] if isinstance(exp_val, (list, np.ndarray)) else exp_val)
    else:
        raw = np.asarray(shap_values, dtype=np.float64)
        arr = raw[0, :, -1] if raw.ndim == 3 else raw[0]
        exp_val = explainer.expected_value
        base = float(np.ravel(exp_val)[-1])
    return base, arr


def _format_plain_english(
    feature_name: str,
    feature_value: float,
    contribution: float,
    parsed: Optional[ParsedURL] = None,
    matched_brand: Optional[str] = None,
) -> str:
    """Turn a single feature contribution into a grounded, plain-English explanation."""
    increases = contribution >= 0
    if increases:
        if feature_name == "brand_similarity_risk" and matched_brand:
            return f"The domain resembles known brand '{matched_brand}'."
        if feature_name == "brand_exact_in_subdomain" and matched_brand:
            return f"Known brand '{matched_brand}' appears in the subdomain of another domain."
        if feature_name == "suspicious_token_count":
            count = int(feature_value)
            if count >= 2:
                return f"The URL contains {count} suspicious account or verification keywords."
            return "The URL contains a suspicious account or verification keyword."
        if feature_name == "tld_is_suspicious" and parsed and parsed.tld:
            return f"The URL uses a frequently abused top-level domain (.{parsed.tld})."
        if feature_name == "url_entropy":
            return f"The URL shows an unusually random-looking pattern (entropy {feature_value:.2f})."
        if feature_name == "subdomain_count" and int(feature_value) > 0:
            return f"The URL uses {int(feature_value)} nested subdomain(s)."
        if feature_name == "path_length" and int(feature_value) > 0:
            return f"The URL path length ({int(feature_value)} chars) raised the phishing risk."
        if feature_name == "path_depth" and int(feature_value) > 0:
            return f"The URL path depth ({int(feature_value)} segment(s)) raised the phishing risk."
        if feature_name == "url_length":
            return f"The URL length ({int(feature_value)} chars) increased the predicted risk."
        return _INCREASE_RISK_TEMPLATES.get(
            feature_name,
            f"Feature '{feature_name}' ({feature_value:.2f}) increased phishing risk.",
        )

    if feature_name == "path_length":
        return f"The URL has a short/empty path ({int(feature_value)} chars), lowering phishing risk."
    if feature_name == "url_length":
        return f"The URL length ({int(feature_value)} chars) is concise, lowering phishing risk."
    return _REDUCE_RISK_TEMPLATES.get(
        feature_name,
        f"Feature '{feature_name}' ({feature_value:.2f}) lowered phishing risk.",
    )


class ModelExplainer:
    """Computes additive per-URL feature contributions for supported tree pipelines."""

    def __init__(self, pipeline: Any, feature_names: List[str]) -> None:
        self.pipeline = pipeline
        self.feature_names = list(feature_names)
        self.clf, self.preprocessor = _unwrap_pipeline(pipeline)
        self.clf_type = f"{type(self.clf).__module__}.{type(self.clf).__name__}"

    def _transform_row(self, row_df: pd.DataFrame) -> np.ndarray:
        if self.preprocessor is not None:
            return np.asarray(self.preprocessor.transform(row_df), dtype=np.float64)
        return np.asarray(row_df.to_numpy(dtype=np.float64), dtype=np.float64)

    def explain_row(
        self,
        features: Dict[str, float],
        parsed: Optional[ParsedURL] = None,
        matched_brand: Optional[str] = None,
        top_k: int = 5,
        verdict: Optional[str] = None,
    ) -> ExplanationResult:
        """Compute per-URL feature contributions and plain-English reasons."""
        row_df = pd.DataFrame([features], columns=self.feature_names)
        x_2d = self._transform_row(row_df)
        x_row = x_2d[0]

        method = "unknown"
        base_value = 0.0
        contribs: np.ndarray

        if "xgboost" in self.clf_type.lower():
            base_value, contribs = _xgboost_treeshap_contributions(self.clf, x_2d)
            method = "xgboost_treeshap"
        else:
            shap_res = _try_shap_tree_explainer(self.clf, x_2d)
            if shap_res is not None:
                base_value, contribs = shap_res
                method = "shap_tree_explainer"
            elif hasattr(self.clf, "_predictors") and hasattr(self.clf, "_baseline_prediction"):
                base_value, contribs = _saabas_hgb_contributions(self.clf, x_row)
                method = "hgb_tree_path_saabas"
            elif hasattr(self.clf, "estimators_") and hasattr(self.clf.estimators_[0], "tree_"):
                base_value, contribs = _saabas_rf_contributions(self.clf, x_row)
                method = "rf_tree_path_saabas"
            else:
                raise RuntimeError(f"Unsupported model type for tree explanation: {self.clf_type}")

        contrib_map = {
            name: round(float(val), 6) for name, val in zip(self.feature_names, contribs)
        }
        raw_score = float(base_value + np.sum(contribs))

        # Rank non-zero contributions by absolute magnitude.
        ranked = sorted(
            (
                (name, float(features.get(name, 0.0)), float(val))
                for name, val in zip(self.feature_names, contribs)
            ),
            key=lambda item: abs(item[2]),
            reverse=True,
        )

        top_contributions: List[Dict[str, Any]] = []
        for name, f_val, c_val in ranked[:top_k]:
            if abs(c_val) < 1e-6:
                continue
            top_contributions.append(
                {
                    "feature": name,
                    "value": round(f_val, 6),
                    "contribution": round(c_val, 6),
                    "direction": "increases_risk" if c_val >= 0 else "reduces_risk",
                }
            )

        # Build plain-English reasons aligned with the prediction direction when available.
        if verdict == "phishing":
            aligned = [item for item in ranked if item[2] > 1e-6]
            reason_candidates = aligned[:top_k] if aligned else ranked[:top_k]
        elif verdict == "legitimate":
            aligned = [item for item in ranked if item[2] < -1e-6]
            reason_candidates = aligned[:top_k] if aligned else ranked[:top_k]
        else:
            reason_candidates = [item for item in ranked if abs(item[2]) >= 1e-6][:top_k]

        reasons: List[Dict[str, Any]] = []
        for name, f_val, c_val in reason_candidates:
            reasons.append(
                {
                    "feature": name,
                    "explanation": _format_plain_english(
                        feature_name=name,
                        feature_value=f_val,
                        contribution=c_val,
                        parsed=parsed,
                        matched_brand=matched_brand,
                    ),
                    "contribution": round(c_val, 6),
                    "direction": "increases_risk" if c_val >= 0 else "reduces_risk",
                }
            )

        if not reasons:
            reasons.append(
                {
                    "feature": "baseline",
                    "explanation": "Prediction matched the model baseline with no dominant individual feature shift.",
                    "contribution": 0.0,
                    "direction": "neutral",
                }
            )

        return ExplanationResult(
            method=method,
            base_value=round(base_value, 6),
            prediction_raw_score=round(raw_score, 6),
            contributions=contrib_map,
            top_contributions=top_contributions,
            reasons=reasons,
        )

    def explain_matrix(self, X_df: pd.DataFrame) -> Tuple[str, np.ndarray, np.ndarray]:
        """Batch-compute contributions for dataset-level error analysis."""
        x_2d = self._transform_row(X_df[self.feature_names])
        if "xgboost" in self.clf_type.lower():
            import xgboost as xgb

            booster = self.clf.get_booster() if hasattr(self.clf, "get_booster") else self.clf
            raw = booster.predict(xgb.DMatrix(x_2d), pred_contribs=True)
            return "xgboost_treeshap", raw[:, -1], raw[:, :-1]

        bases = np.zeros(x_2d.shape[0], dtype=np.float64)
        contribs = np.zeros_like(x_2d, dtype=np.float64)
        if hasattr(self.clf, "_predictors") and hasattr(self.clf, "_baseline_prediction"):
            method = "hgb_tree_path_saabas"
            fn = _saabas_hgb_contributions
        elif hasattr(self.clf, "estimators_") and hasattr(self.clf.estimators_[0], "tree_"):
            method = "rf_tree_path_saabas"
            fn = _saabas_rf_contributions
        else:
            raise RuntimeError(f"Unsupported model type for batch explanation: {self.clf_type}")

        for i in range(x_2d.shape[0]):
            bases[i], contribs[i] = fn(self.clf, x_2d[i])
        return method, bases, contribs
