"""Day 2 model evaluation, false-positive/negative error analysis, and candidate comparison.

Evaluates:
1. Existing Day 1 selected model (`ml/artifacts/model.joblib`) on held-out split.
2. Regularized `HistGradientBoostingClassifier(max_features=0.35)` to reduce single-feature dominance.
3. `XGBClassifier` (enables native exact TreeSHAP via `pred_contribs=True`).

Outputs:
- ml/evaluation/day2_metrics.json
- ml/evaluation/day2_evaluation_report.md

Safety: strictly offline feature extraction. Never visits live URLs.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_curve,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"
for p in (str(BACKEND_DIR), str(PROJECT_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from app.services.explainer import ModelExplainer  # noqa: E402
from app.services.feature_extractor import FEATURE_NAMES, extract_features, parse_url_safe  # noqa: E402
from ml.training.train import RANDOM_STATE, _split_train_test  # noqa: E402

# Out-of-distribution stress checks ONLY — never used for training or headline metrics.
_OOD_BENIGN_DEEP_URLS = [
    "https://github.com/scikit-learn/scikit-learn/issues",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://stackoverflow.com/questions/12345/example",
]
_OOD_PHISHING_STYLE_URLS = [
    "https://secure-paypa1-login.example.xyz/account/verify",
    "http://192.0.2.10/login/confirm-password",
    "https://paypal.verify.example.top/auth/update",
    "https://xn--pple-43d.com/signin/billing",
]


def _extract_matrix(urls: pd.Series) -> pd.DataFrame:
    return pd.DataFrame([extract_features(str(u)) for u in urls], columns=FEATURE_NAMES, dtype=np.float64)


def _redact_url_for_report(raw_url: str) -> str:
    """Strip query params/fragments so reports never leak tokens or PII."""
    try:
        parsed = parse_url_safe(raw_url)
        scheme = f"{parsed.scheme}://" if parsed.scheme else ""
        host = parsed.ascii_hostname or parsed.hostname
        return f"{scheme}{host}{parsed.path[:80]}"
    except ValueError:
        return "<unparseable>"


def _threshold_sweep(y_true: np.ndarray, y_prob: np.ndarray) -> List[Dict[str, float]]:
    rows: List[Dict[str, float]] = []
    for thr in (0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80):
        preds = (y_prob >= thr).astype(int)
        cm = confusion_matrix(y_true, preds, labels=[0, 1])
        tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
        rows.append(
            {
                "threshold": thr,
                "precision": round(float(precision_score(y_true, preds, zero_division=0)), 4),
                "recall": round(float(recall_score(y_true, preds, zero_division=0)), 4),
                "f1_score": round(float(f1_score(y_true, preds, zero_division=0)), 4),
                "fpr": round(float(fpr), 4),
                "fnr": round(float(fnr), 4),
                "fp": fp,
                "fn": fn,
            }
        )
    return rows


def _risk_policy_breakdown(y_true: np.ndarray, y_prob: np.ndarray) -> Dict[str, Dict[str, int]]:
    scores = np.rint(y_prob * 100).astype(int)
    buckets = {
        "low_risk_0_29": (scores <= 29),
        "suspicious_30_69": ((scores >= 30) & (scores <= 69)),
        "high_risk_70_100": (scores >= 70),
    }
    summary: Dict[str, Dict[str, int]] = {}
    for name, mask in buckets.items():
        summary[name] = {
            "total": int(mask.sum()),
            "actual_legitimate": int((y_true[mask] == 0).sum()),
            "actual_phishing": int((y_true[mask] == 1).sum()),
        }
    return summary


def _analyze_errors(
    pipeline: Pipeline,
    urls_test: pd.Series,
    X_test: pd.DataFrame,
    y_test: np.ndarray,
    y_prob: np.ndarray,
    threshold: float = 0.5,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], List[Dict[str, Any]]]:
    preds = (y_prob >= threshold).astype(int)
    fp_idx = np.where((y_test == 0) & (preds == 1))[0]
    fn_idx = np.where((y_test == 1) & (preds == 0))[0]

    explainer = ModelExplainer(pipeline, FEATURE_NAMES)
    method, bases, contribs = explainer.explain_matrix(X_test)
    mean_abs = np.mean(np.abs(contribs), axis=0)
    top_global_contrib = [
        {"feature": f, "mean_abs_contribution": round(float(v), 5)}
        for f, v in sorted(zip(FEATURE_NAMES, mean_abs), key=lambda t: t[1], reverse=True)[:12]
    ]

    # Verify additivity on first 100 rows
    clf = pipeline.named_steps["classifier"]
    x_imp = pipeline.named_steps["imputer"].transform(X_test.iloc[:100])
    if hasattr(clf, "decision_function"):
        raw = clf.decision_function(x_imp)
    elif method == "xgboost_treeshap":
        raw = clf.predict(x_imp, output_margin=True)
    else:
        raw = clf.predict_proba(x_imp)[:, 1]
    max_additivity_err = float(np.max(np.abs((bases[:100] + contribs[:100].sum(axis=1)) - raw)))

    def _sample_rows(indices: np.ndarray, limit: int = 10) -> List[Dict[str, Any]]:
        samples: List[Dict[str, Any]] = []
        for idx in indices[:limit]:
            row_c = sorted(
                zip(FEATURE_NAMES, contribs[idx]),
                key=lambda t: abs(t[1]),
                reverse=True,
            )[:4]
            samples.append(
                {
                    "redacted_url": _redact_url_for_report(str(urls_test.iloc[idx])),
                    "actual_label": int(y_test[idx]),
                    "phishing_probability": round(float(y_prob[idx]), 4),
                    "risk_score": int(round(float(y_prob[idx]) * 100)),
                    "top_contributions": [
                        {"feature": k, "contribution": round(float(v), 4)} for k, v in row_c if abs(v) > 1e-6
                    ],
                }
            )
        return samples

    stats = {
        "explainer_method": method,
        "max_additivity_error": round(max_additivity_err, 8),
        "false_positive_count": int(len(fp_idx)),
        "false_negative_count": int(len(fn_idx)),
        "fp_path_length_gt0_rate": round(float((X_test.iloc[fp_idx]["path_length"] > 0).mean()), 4) if len(fp_idx) else 0.0,
        "fn_path_length_eq0_rate": round(float((X_test.iloc[fn_idx]["path_length"] == 0).mean()), 4) if len(fn_idx) else 0.0,
        "fn_has_https_rate": round(float((X_test.iloc[fn_idx]["has_https"] == 1).mean()), 4) if len(fn_idx) else 0.0,
        "fn_common_tld_rate": round(float((X_test.iloc[fn_idx]["tld_is_common_legit"] == 1).mean()), 4) if len(fn_idx) else 0.0,
        "mean_abs_contributions": top_global_contrib,
    }
    return stats, _sample_rows(fp_idx), _sample_rows(fn_idx)


def _ood_stress_check(pipeline: Pipeline) -> Dict[str, List[Dict[str, Any]]]:
    explainer = ModelExplainer(pipeline, FEATURE_NAMES)
    out: Dict[str, List[Dict[str, Any]]] = {"benign_deep_urls": [], "phishing_style_urls": []}
    for group_name, urls in (
        ("benign_deep_urls", _OOD_BENIGN_DEEP_URLS),
        ("phishing_style_urls", _OOD_PHISHING_STYLE_URLS),
    ):
        for url in urls:
            feats = extract_features(url)
            df_row = pd.DataFrame([feats], columns=FEATURE_NAMES)
            prob = float(pipeline.predict_proba(df_row)[0, 1])
            exp = explainer.explain_row(feats, top_k=3)
            out[group_name].append(
                {
                    "url": url,
                    "phishing_probability": round(prob, 4),
                    "risk_score": int(round(prob * 100)),
                    "top_feature": exp.top_contributions[0]["feature"] if exp.top_contributions else None,
                    "top_contribution": exp.top_contributions[0]["contribution"] if exp.top_contributions else 0.0,
                }
            )
    return out


def _evaluate_pipeline(
    name: str,
    pipeline: Pipeline,
    urls_test: pd.Series,
    X_test: pd.DataFrame,
    y_test: np.ndarray,
) -> Dict[str, Any]:
    y_prob = pipeline.predict_proba(X_test)[:, 1]
    y_pred = (y_prob >= 0.5).astype(int)
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    pr_prec, pr_rec, _ = precision_recall_curve(y_test, y_prob)
    # Sample 11 points along PR curve for compact JSON serialization
    sample_idx = np.linspace(0, len(pr_prec) - 1, num=min(11, len(pr_prec)), dtype=int)
    pr_curve_sample = [
        {"precision": round(float(pr_prec[i]), 4), "recall": round(float(pr_rec[i]), 4)}
        for i in sample_idx
    ]

    error_stats, fp_samples, fn_samples = _analyze_errors(pipeline, urls_test, X_test, y_test, y_prob)
    ood = _ood_stress_check(pipeline)
    cls_report = classification_report(
        y_test, y_pred, target_names=["legitimate", "phishing"], output_dict=True, zero_division=0
    )

    return {
        "name": name,
        "test_metrics": {
            "accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
            "precision": round(float(precision_score(y_test, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_test, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_test, y_pred, zero_division=0)), 4),
            "roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
            "pr_auc": round(float(average_precision_score(y_test, y_prob)), 4),
            "false_positive_rate": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
            "false_negative_rate": round(float(fn / (fn + tp)) if (fn + tp) else 0.0, 4),
            "confusion_matrix": [[tn, fp], [fn, tp]],
        },
        "classification_report": cls_report,
        "pr_curve_sample": pr_curve_sample,
        "threshold_sweep": _threshold_sweep(y_test, y_prob),
        "risk_policy_buckets": _risk_policy_breakdown(y_test, y_prob),
        "error_analysis": error_stats,
        "sample_false_positives": fp_samples,
        "sample_false_negatives": fn_samples,
        "ood_stress_check": ood,
    }


def _render_report(payload: Dict[str, Any]) -> str:
    lines = [
        "# Phishing Guard — Day 2 Model Evaluation & Explainability Report",
        "",
        f"- **Generated (UTC):** {payload['generated_at']}",
        f"- **Dataset:** `{payload['dataset_path']}` ({payload['total_records']} records, held-out test: {payload['test_records']})",
        f"- **Split Strategy:** `{payload['split_strategy']}` (domain overlap: `{payload['domain_overlap']}`)",
        "",
        "## Model Comparison (Held-Out Test Set)",
        "",
        "| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | FP | FN | Explainer | Max Additivity Err |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |",
    ]
    for name, info in payload["models"].items():
        tm = info["test_metrics"]
        ea = info["error_analysis"]
        cm = tm["confusion_matrix"]
        lines.append(
            f"| `{name}` | {tm['accuracy']:.4f} | {tm['precision']:.4f} | {tm['recall']:.4f} | "
            f"{tm['f1_score']:.4f} | {tm['roc_auc']:.4f} | {tm['pr_auc']:.4f} | "
            f"{cm[0][1]} | {cm[1][0]} | `{ea['explainer_method']}` | {ea['max_additivity_error']:.2e} |"
        )

    lines.append("")
    for name, info in payload["models"].items():
        ea = info["error_analysis"]
        buckets = info["risk_policy_buckets"]
        lines.extend(
            [
                f"## Model Details: `{name}`",
                "",
                "### Threshold Sweep (Held-Out Test Set)",
                "",
                "| Threshold | Precision | Recall | F1 | FPR | FNR | FP | FN |",
                "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for row in info["threshold_sweep"]:
            lines.append(
                f"| {row['threshold']:.2f} | {row['precision']:.4f} | {row['recall']:.4f} | "
                f"{row['f1_score']:.4f} | {row['fpr']:.4f} | {row['fnr']:.4f} | {row['fp']} | {row['fn']} |"
            )

        lines.extend(
            [
                "",
                "### Risk Score Policy Buckets (0–29 Low / 30–69 Suspicious / 70–100 High)",
                "",
                "| Bucket | Total | Actual Legitimate | Actual Phishing |",
                "| --- | ---: | ---: | ---: |",
                f"| 0–29 (Low risk) | {buckets['low_risk_0_29']['total']} | {buckets['low_risk_0_29']['actual_legitimate']} | {buckets['low_risk_0_29']['actual_phishing']} |",
                f"| 30–69 (Suspicious) | {buckets['suspicious_30_69']['total']} | {buckets['suspicious_30_69']['actual_legitimate']} | {buckets['suspicious_30_69']['actual_phishing']} |",
                f"| 70–100 (High risk) | {buckets['high_risk_70_100']['total']} | {buckets['high_risk_70_100']['actual_legitimate']} | {buckets['high_risk_70_100']['actual_phishing']} |",
                "",
                "### False Positive / False Negative Analysis",
                "",
                f"- False positives: **{ea['false_positive_count']}** (fraction with `path_length > 0`: {ea['fp_path_length_gt0_rate']:.1%})",
                f"- False negatives: **{ea['false_negative_count']}** (fraction with `path_length == 0`: {ea['fn_path_length_eq0_rate']:.1%}, HTTPS: {ea['fn_has_https_rate']:.1%}, common TLD: {ea['fn_common_tld_rate']:.1%})",
                "",
                "Top features by mean absolute per-URL contribution:",
                "",
                "| Feature | Mean |Contribution| |",
                "| --- | ---: |",
            ]
        )
        for item in ea["mean_abs_contributions"][:8]:
            lines.append(f"| `{item['feature']}` | {item['mean_abs_contribution']:.5f} |")

        lines.extend(
            [
                "",
                "### Out-of-Distribution Stress Check (Diagnostic Only — Not Headline Metric)",
                "",
                "| Group | URL | Phishing Prob | Risk Score | Top Feature | Contribution |",
                "| --- | --- | ---: | ---: | --- | ---: |",
            ]
        )
        for grp in ("benign_deep_urls", "phishing_style_urls"):
            for item in info["ood_stress_check"][grp]:
                lines.append(
                    f"| {grp} | `{item['url']}` | {item['phishing_probability']:.4f} | "
                    f"{item['risk_score']} | `{item['top_feature']}` | {item['top_contribution']:.4f} |"
                )
        lines.append("")

    return "\n".join(lines)


def run_day2_evaluation() -> Dict[str, Any]:
    dataset_path = PROJECT_ROOT / "ml" / "datasets" / "processed" / "combined_dataset.csv"
    df = pd.read_csv(dataset_path)
    print(f"[eval] Loaded {len(df)} records from {dataset_path.name}", flush=True)

    X = _extract_matrix(df["url"])
    y = df["label"].to_numpy(dtype=np.int64)
    groups = df["registrable_domain"].fillna("unknown").astype(str)
    train_idx, test_idx, split_strategy, domain_overlap = _split_train_test(
        X, y, groups, test_size=0.2, random_state=RANDOM_STATE
    )
    X_train, y_train = X.iloc[train_idx], y[train_idx]
    X_test, y_test = X.iloc[test_idx], y[test_idx]
    urls_test = df["url"].iloc[test_idx].reset_index(drop=True)

    models_results: Dict[str, Any] = {}

    # 1. Existing Day 1 model (hist_gradient_boosting v1.0.0)
    day1_bundle = joblib.load(PROJECT_ROOT / "ml" / "artifacts" / "model.joblib")
    print("[eval] Evaluating Day 1 hist_gradient_boosting (v1.0.0)...", flush=True)
    models_results["day1_hgb_v1"] = _evaluate_pipeline(
        "day1_hgb_v1", day1_bundle["pipeline"], urls_test, X_test, y_test
    )

    # 2. Candidate: Regularized HGB with feature subsampling to diversify feature contributions
    print("[eval] Training & evaluating regularized HGB (max_features=0.35)...", flush=True)
    hgb_reg = Pipeline(
        steps=[
            ("imputer", SimpleImputer(strategy="median")),
            (
                "classifier",
                HistGradientBoostingClassifier(
                    max_iter=250,
                    learning_rate=0.06,
                    max_depth=8,
                    max_features=0.35,
                    min_samples_leaf=20,
                    l2_regularization=2.0,
                    class_weight="balanced",
                    random_state=RANDOM_STATE,
                ),
            ),
        ]
    )
    hgb_reg.fit(X_train, y_train)
    models_results["hgb_regularized_subsampled"] = _evaluate_pipeline(
        "hgb_regularized_subsampled", hgb_reg, urls_test, X_test, y_test
    )

    # 3. Candidate: XGBoost with native exact TreeSHAP (`pred_contribs=True`)
    try:
        from xgboost import XGBClassifier

        print("[eval] Training & evaluating XGBClassifier (native TreeSHAP)...", flush=True)
        neg = int((y_train == 0).sum())
        pos = int((y_train == 1).sum())
        xgb_pipe = Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                (
                    "classifier",
                    XGBClassifier(
                        n_estimators=250,
                        learning_rate=0.06,
                        max_depth=6,
                        subsample=0.8,
                        colsample_bytree=0.4,
                        reg_lambda=2.0,
                        scale_pos_weight=(neg / max(pos, 1)),
                        eval_metric="logloss",
                        n_jobs=-1,
                        random_state=RANDOM_STATE,
                    ),
                ),
            ]
        )
        xgb_pipe.fit(X_train, y_train)
        models_results["xgboost_treeshap"] = _evaluate_pipeline(
            "xgboost_treeshap", xgb_pipe, urls_test, X_test, y_test
        )

        # Save XGBoost candidate artifact separately (v2.0.0) without overwriting Day 1 model.joblib!
        xgb_artifact_path = PROJECT_ROOT / "ml" / "artifacts" / "model_xgboost_v2.joblib"
        joblib.dump(
            {
                "pipeline": xgb_pipe,
                "model_name": "xgboost_treeshap",
                "model_version": "2.0.0-xgb",
                "feature_names": FEATURE_NAMES,
                "threshold": 0.5,
                "trained_at": datetime.now(timezone.utc).isoformat(),
            },
            xgb_artifact_path,
        )
        print(f"[eval] Saved XGBoost candidate -> {xgb_artifact_path.name}", flush=True)
    except ImportError:
        print("[eval] xgboost not installed; skipping XGBoost candidate.", flush=True)

    payload: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset_path": "ml/datasets/processed/combined_dataset.csv",
        "total_records": int(len(df)),
        "train_records": int(len(X_train)),
        "test_records": int(len(X_test)),
        "split_strategy": split_strategy,
        "domain_overlap": int(domain_overlap),
        "models": models_results,
    }

    eval_dir = PROJECT_ROOT / "ml" / "evaluation"
    eval_dir.mkdir(parents=True, exist_ok=True)
    (eval_dir / "day2_metrics.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    (eval_dir / "day2_evaluation_report.md").write_text(_render_report(payload), encoding="utf-8")
    print("[eval] Wrote day2_metrics.json and day2_evaluation_report.md", flush=True)
    return payload


if __name__ == "__main__":
    run_day2_evaluation()
