"""Baseline ML training, evaluation, and artifact export pipeline.

Models trained:
- Baseline: RandomForestClassifier (balanced class weighting)
- Candidate: HistGradientBoostingClassifier (main gradient boosting model)

Leakage controls:
- Exact URL and near-duplicate (host + path) deduplication before splitting.
- Domain-grouped stratified split (StratifiedGroupKFold) when sufficient
  registrable domains exist, preventing same-domain leakage between train/test.
- All preprocessing (SimpleImputer) is fit strictly inside scikit-learn Pipelines.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import (
    StratifiedGroupKFold,
    StratifiedKFold,
    StratifiedShuffleSplit,
)
from sklearn.pipeline import Pipeline

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.services.feature_extractor import FEATURE_NAMES, extract_features  # noqa: E402
from ml.training.dataset_loader import (  # noqa: E402
    DatasetBuildResult,
    discover_and_load_datasets,
    load_benign_top_sites,
    load_labeled_csv,
    load_openphish_txt,
    load_phishtank_csv,
    build_combined_dataset,
    save_dataset_bundle,
)

MODEL_VERSION = "1.0.0"
RANDOM_STATE = 42


def _extract_feature_matrix(urls: pd.Series) -> pd.DataFrame:
    rows: List[Dict[str, float]] = []
    for url in urls:
        feats = extract_features(str(url))
        rows.append(feats)
    return pd.DataFrame(rows, columns=FEATURE_NAMES, dtype=np.float64)


def _split_train_test(
    X: pd.DataFrame,
    y: np.ndarray,
    groups: pd.Series,
    test_size: float = 0.2,
    random_state: int = RANDOM_STATE,
) -> Tuple[np.ndarray, np.ndarray, str, int]:
    """Create a leakage-aware stratified train/test split."""
    n_splits = max(2, int(round(1.0 / test_size)))
    unique_groups_per_class = (
        pd.DataFrame({"y": y, "g": groups.values}).groupby("y")["g"].nunique().to_dict()
    )
    min_class_groups = min(unique_groups_per_class.values()) if unique_groups_per_class else 0

    if min_class_groups >= n_splits:
        sgkf = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
        train_idx, test_idx = next(sgkf.split(X, y, groups=groups.values))
        overlap = len(set(groups.iloc[train_idx]).intersection(set(groups.iloc[test_idx])))
        return train_idx, test_idx, f"StratifiedGroupKFold(n_splits={n_splits}, group=registrable_domain)", overlap

    splitter = StratifiedShuffleSplit(n_splits=1, test_size=test_size, random_state=random_state)
    train_idx, test_idx = next(splitter.split(X, y))
    overlap = len(set(groups.iloc[train_idx]).intersection(set(groups.iloc[test_idx])))
    return train_idx, test_idx, f"StratifiedShuffleSplit(test_size={test_size})", overlap


def _build_pipelines(random_state: int = RANDOM_STATE) -> Dict[str, Pipeline]:
    return {
        "random_forest": Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                (
                    "classifier",
                    RandomForestClassifier(
                        n_estimators=300,
                        max_depth=None,
                        min_samples_leaf=2,
                        class_weight="balanced",
                        n_jobs=-1,
                        random_state=random_state,
                    ),
                ),
            ]
        ),
        "hist_gradient_boosting": Pipeline(
            steps=[
                ("imputer", SimpleImputer(strategy="median")),
                (
                    "classifier",
                    HistGradientBoostingClassifier(
                        max_iter=250,
                        learning_rate=0.08,
                        max_depth=8,
                        min_samples_leaf=20,
                        l2_regularization=1.0,
                        class_weight="balanced",
                        random_state=random_state,
                    ),
                ),
            ]
        ),
    }


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray, y_prob: np.ndarray) -> Dict[str, Any]:
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    roc_auc = float(roc_auc_score(y_true, y_prob)) if len(np.unique(y_true)) > 1 else 0.0
    pr_auc = float(average_precision_score(y_true, y_prob)) if len(np.unique(y_true)) > 1 else 0.0

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(roc_auc, 4),
        "pr_auc": round(pr_auc, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "counts": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def _run_cv(
    pipeline_builder_name: str,
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    groups_train: pd.Series,
    cv_folds: int = 5,
    random_state: int = RANDOM_STATE,
) -> Dict[str, Any]:
    class_counts = pd.Series(y_train).value_counts().to_dict()
    min_class = min(class_counts.values()) if class_counts else 0
    unique_groups = (
        pd.DataFrame({"y": y_train, "g": groups_train.values}).groupby("y")["g"].nunique().to_dict()
    )
    min_class_groups = min(unique_groups.values()) if unique_groups else 0

    n_splits = min(cv_folds, min_class)
    if n_splits < 2:
        return {"folds": 0, "strategy": "skipped_insufficient_samples"}

    if min_class_groups >= n_splits:
        splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
        split_iter = list(splitter.split(X_train, y_train, groups=groups_train.values))
        strategy = f"StratifiedGroupKFold(n_splits={n_splits})"
    else:
        splitter = StratifiedKFold(n_splits=n_splits, shuffle=True, random_state=random_state)
        split_iter = list(splitter.split(X_train, y_train))
        strategy = f"StratifiedKFold(n_splits={n_splits})"

    precisions, recalls, f1s, roc_aucs = [], [], [], []
    for tr_idx, val_idx in split_iter:
        model = _build_pipelines(random_state=random_state)[pipeline_builder_name]
        model.fit(X_train.iloc[tr_idx], y_train[tr_idx])
        probs = model.predict_proba(X_train.iloc[val_idx])[:, 1]
        preds = (probs >= 0.5).astype(int)
        metrics = _compute_metrics(y_train[val_idx], preds, probs)
        precisions.append(metrics["precision"])
        recalls.append(metrics["recall"])
        f1s.append(metrics["f1_score"])
        roc_aucs.append(metrics["roc_auc"])

    return {
        "folds": n_splits,
        "strategy": strategy,
        "precision_mean": round(float(np.mean(precisions)), 4),
        "precision_std": round(float(np.std(precisions)), 4),
        "recall_mean": round(float(np.mean(recalls)), 4),
        "recall_std": round(float(np.std(recalls)), 4),
        "f1_mean": round(float(np.mean(f1s)), 4),
        "f1_std": round(float(np.std(f1s)), 4),
        "roc_auc_mean": round(float(np.mean(roc_aucs)), 4),
        "roc_auc_std": round(float(np.std(roc_aucs)), 4),
    }


def _extract_feature_importances(pipeline: Pipeline) -> List[Dict[str, Any]]:
    clf = pipeline.named_steps["classifier"]
    if hasattr(clf, "feature_importances_"):
        importances = clf.feature_importances_
        pairs = sorted(
            zip(FEATURE_NAMES, [float(v) for v in importances]),
            key=lambda item: item[1],
            reverse=True,
        )
        return [{"feature": name, "importance": round(val, 5)} for name, val in pairs[:15]]
    return []


def _render_markdown_report(metrics_payload: Dict[str, Any]) -> str:
    ds = metrics_payload["dataset_summary"]
    sel_name = metrics_payload["selected_model"]
    sel_test = metrics_payload["test_metrics"]
    cm = sel_test["confusion_matrix"]

    lines = [
        "# Phishing Guard — Day 1 Model Evaluation Report",
        "",
        f"- **Generated (UTC):** {metrics_payload['trained_at']}",
        f"- **Model Version:** `{metrics_payload['model_version']}`",
        f"- **Selected Model:** `{sel_name}` (selection criterion: F1-score, tie-breaker: recall)",
        f"- **Split Strategy:** `{metrics_payload['split_strategy']}`",
        f"- **Domain Overlap (Train vs Test):** `{metrics_payload['train_test_domain_overlap']}`",
        f"- **Features Used:** `{metrics_payload['feature_count']}`",
        f"- **Threshold:** `{metrics_payload['threshold']}`",
        "",
        "## Dataset Summary",
        "",
        f"- Final deduplicated records: **{ds['final_records']}**",
        f"- Train records: **{ds['train_records']}** | Test records: **{ds['test_records']}**",
        f"- Unique registrable domains: **{ds['unique_registrable_domains']}**",
        f"- Class distribution (0=legitimate, 1=phishing): `{ds['class_distribution']}`",
        f"- Exact duplicates removed: **{ds['exact_duplicates_removed']}**",
        f"- Near-duplicates removed (host+path): **{ds['near_duplicates_removed']}**",
        f"- Conflicting-label URLs removed: **{ds['conflicting_label_rows_removed']}**",
        "",
        "### Sources",
        "",
        "| Source | Type | Label | Collected | Raw Rows | Accepted | Malformed | Missing URL | Invalid Label |",
        "| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for src in ds.get("sources", []):
        lines.append(
            f"| {src['source_name']} | {src['source_type']} | {src['label']} | "
            f"{src['collected_at']} | {src['raw_rows']} | {src['accepted_rows']} | "
            f"{src['malformed_rows']} | {src['missing_url_rows']} | {src['invalid_label_rows']} |"
        )

    lines.extend(
        [
            "",
            "## Model Comparison (Held-Out Test Set)",
            "",
            "| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | FNR | CV F1 (mean +/- std) |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for name, info in metrics_payload["all_models"].items():
        tm = info["test_metrics"]
        cv = info["cross_validation"]
        cv_str = f"{cv['f1_mean']:.4f} +/- {cv['f1_std']:.4f}" if cv.get("folds", 0) > 0 else "N/A"
        marker = " (selected)" if name == sel_name else ""
        lines.append(
            f"| `{name}`{marker} | {tm['accuracy']:.4f} | {tm['precision']:.4f} | {tm['recall']:.4f} | "
            f"{tm['f1_score']:.4f} | {tm['roc_auc']:.4f} | {tm['pr_auc']:.4f} | "
            f"{tm['false_positive_rate']:.4f} | {tm['false_negative_rate']:.4f} | {cv_str} |"
        )

    lines.extend(
        [
            "",
            f"## Selected Model Confusion Matrix (`{sel_name}`)",
            "",
            "| | Predicted Legitimate (0) | Predicted Phishing (1) |",
            "| --- | ---: | ---: |",
            f"| **Actual Legitimate (0)** | TN = {cm[0][0]} | FP = {cm[0][1]} |",
            f"| **Actual Phishing (1)** | FN = {cm[1][0]} | TP = {cm[1][1]} |",
            "",
        ]
    )

    if metrics_payload.get("warnings"):
        lines.extend(["## Known Limitations & Bias Warnings", ""])
        for w in metrics_payload["warnings"]:
            lines.append(f"- {w}")
        lines.append("")

    if metrics_payload.get("top_features"):
        lines.extend(
            [
                "## Top Feature Importances (Baseline Random Forest)",
                "",
                "| Feature | Importance |",
                "| --- | ---: |",
            ]
        )
        for item in metrics_payload["top_features"]:
            lines.append(f"| `{item['feature']}` | {item['importance']:.5f} |")
        lines.append("")

    return "\n".join(lines)


def train_and_evaluate(
    dataset_result: DatasetBuildResult,
    artifacts_dir: Path,
    evaluation_dir: Path,
    model_version: str = MODEL_VERSION,
    test_size: float = 0.2,
    cv_folds: int = 5,
    threshold: float = 0.5,
) -> Dict[str, Any]:
    """Train RandomForest & HistGradientBoosting models, evaluate, and save best artifact."""
    df = dataset_result.dataframe.copy()
    manifest = dataset_result.manifest

    if df["label"].nunique() < 2:
        raise ValueError("Training requires both classes (0=legitimate and 1=phishing).")

    print(f"[train] Extracting {len(FEATURE_NAMES)} offline features for {len(df)} URLs...", flush=True)
    X = _extract_feature_matrix(df["url"])
    y = df["label"].to_numpy(dtype=np.int64)
    groups = df["registrable_domain"].fillna("unknown").astype(str)

    # Detect potential dataset shortcut bias (e.g., benign top-sites having almost no paths)
    warnings: List[str] = []
    benign_path_rate = float((X.loc[y == 0, "path_length"] > 1).mean()) if (y == 0).any() else 0.0
    phish_path_rate = float((X.loc[y == 1, "path_length"] > 1).mean()) if (y == 1).any() else 0.0
    if benign_path_rate < 0.05 and phish_path_rate > 0.50:
        warnings.append(
            f"Path-distribution bias detected: only {benign_path_rate:.1%} of legitimate URLs have non-root paths "
            f"vs {phish_path_rate:.1%} of phishing URLs. Add legitimate deep-path URLs (e.g. from Common Crawl / "
            "curated benign URL lists) before production deployment to reduce false positives on deep benign links."
        )
    benign_https_rate = float((X.loc[y == 0, "has_https"] == 1).mean()) if (y == 0).any() else 0.0
    phish_https_rate = float((X.loc[y == 1, "has_https"] == 1).mean()) if (y == 1).any() else 0.0
    if benign_https_rate > 0.95 and phish_https_rate < 0.50:
        warnings.append(
            f"Scheme-distribution bias detected: {benign_https_rate:.1%} of legitimate URLs use HTTPS vs "
            f"{phish_https_rate:.1%} of phishing URLs. Ensure benign lists are not exclusively https://."
        )

    train_idx, test_idx, split_strategy, domain_overlap = _split_train_test(
        X, y, groups, test_size=test_size, random_state=RANDOM_STATE
    )
    X_train, y_train, g_train = X.iloc[train_idx], y[train_idx], groups.iloc[train_idx]
    X_test, y_test = X.iloc[test_idx], y[test_idx]

    print(f"[train] Split strategy: {split_strategy}", flush=True)
    print(f"[train] Train size: {len(X_train)} | Test size: {len(X_test)} | Domain overlap: {domain_overlap}", flush=True)

    pipelines = _build_pipelines(random_state=RANDOM_STATE)
    all_models_report: Dict[str, Any] = {}
    trained_pipelines: Dict[str, Pipeline] = {}

    for name, pipeline in pipelines.items():
        print(f"[train] Running {cv_folds}-fold CV for '{name}'...", flush=True)
        cv_metrics = _run_cv(name, X_train, y_train, g_train, cv_folds=cv_folds, random_state=RANDOM_STATE)

        print(f"[train] Fitting final '{name}' pipeline on full training split...", flush=True)
        pipeline.fit(X_train, y_train)
        probs = pipeline.predict_proba(X_test)[:, 1]
        preds = (probs >= threshold).astype(int)
        test_metrics = _compute_metrics(y_test, preds, probs)

        trained_pipelines[name] = pipeline
        all_models_report[name] = {
            "test_metrics": test_metrics,
            "cross_validation": cv_metrics,
            "params": {k: str(v) for k, v in pipeline.named_steps["classifier"].get_params().items()},
        }
        print(
            f"[train] '{name}' test -> F1={test_metrics['f1_score']:.4f} "
            f"P={test_metrics['precision']:.4f} R={test_metrics['recall']:.4f} "
            f"ROC-AUC={test_metrics['roc_auc']:.4f} CM={test_metrics['confusion_matrix']}",
            flush=True,
        )

    # Select best model by F1-score, then recall (penalize false negatives), then ROC-AUC.
    selected_name = max(
        all_models_report.keys(),
        key=lambda k: (
            all_models_report[k]["test_metrics"]["f1_score"],
            all_models_report[k]["test_metrics"]["recall"],
            all_models_report[k]["test_metrics"]["roc_auc"],
        ),
    )
    selected_pipeline = trained_pipelines[selected_name]
    rf_importances = _extract_feature_importances(trained_pipelines["random_forest"])

    trained_at = datetime.now(timezone.utc).isoformat()
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    evaluation_dir.mkdir(parents=True, exist_ok=True)

    # Save best model bundle via joblib
    model_path = artifacts_dir / "model.joblib"
    joblib.dump(
        {
            "pipeline": selected_pipeline,
            "model_name": selected_name,
            "model_version": model_version,
            "feature_names": FEATURE_NAMES,
            "threshold": threshold,
            "trained_at": trained_at,
        },
        model_path,
    )

    # Save metadata & preprocessing configuration alongside model
    metadata_payload: Dict[str, Any] = {
        "model_name": selected_name,
        "model_version": model_version,
        "trained_at": trained_at,
        "feature_names": FEATURE_NAMES,
        "feature_count": len(FEATURE_NAMES),
        "preprocessing": {
            "imputer_strategy": "median",
            "offline_only": True,
            "deduplicate_near": True,
        },
        "threshold": threshold,
        "split_strategy": split_strategy,
        "train_test_domain_overlap": domain_overlap,
        "random_state": RANDOM_STATE,
        "dataset_manifest": manifest,
    }
    metadata_path = artifacts_dir / "model_metadata.json"
    metadata_path.write_text(json.dumps(metadata_payload, indent=2), encoding="utf-8")

    dataset_summary = dict(manifest)
    dataset_summary["train_records"] = int(len(X_train))
    dataset_summary["test_records"] = int(len(X_test))

    metrics_payload: Dict[str, Any] = {
        "selected_model": selected_name,
        "model_version": model_version,
        "trained_at": trained_at,
        "feature_count": len(FEATURE_NAMES),
        "feature_names": FEATURE_NAMES,
        "threshold": threshold,
        "split_strategy": split_strategy,
        "train_test_domain_overlap": domain_overlap,
        "test_metrics": all_models_report[selected_name]["test_metrics"],
        "cross_validation": all_models_report[selected_name]["cross_validation"],
        "dataset_summary": dataset_summary,
        "all_models": all_models_report,
        "top_features": rf_importances,
        "warnings": warnings,
    }
    metrics_path = evaluation_dir / "metrics.json"
    metrics_path.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")

    report_path = evaluation_dir / "evaluation_report.md"
    report_path.write_text(_render_markdown_report(metrics_payload), encoding="utf-8")

    print(f"[train] Saved model -> {model_path}")
    print(f"[train] Saved metadata -> {metadata_path}")
    print(f"[train] Saved metrics -> {metrics_path}")
    print(f"[train] Saved report -> {report_path}")
    return metrics_payload


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Train Day 1 Phishing Guard baseline models.")
    parser.add_argument("--datasets-dir", type=Path, default=PROJECT_ROOT / "ml" / "datasets")
    parser.add_argument("--phishtank-csv", type=Path, default=None)
    parser.add_argument("--openphish-txt", type=Path, default=None)
    parser.add_argument("--benign-file", type=Path, default=None)
    parser.add_argument("--labeled-csv", type=Path, default=None)
    parser.add_argument("--benign-max-rows", type=int, default=None)
    parser.add_argument("--artifacts-dir", type=Path, default=PROJECT_ROOT / "ml" / "artifacts")
    parser.add_argument("--evaluation-dir", type=Path, default=PROJECT_ROOT / "ml" / "evaluation")
    parser.add_argument("--model-version", type=str, default=MODEL_VERSION)
    parser.add_argument("--test-size", type=float, default=0.2)
    parser.add_argument("--cv-folds", type=int, default=5)
    parser.add_argument("--threshold", type=float, default=0.5)
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    explicit_batches = []
    if args.phishtank_csv:
        explicit_batches.append(load_phishtank_csv(args.phishtank_csv))
    if args.openphish_txt:
        explicit_batches.append(load_openphish_txt(args.openphish_txt))
    if args.benign_file:
        explicit_batches.append(load_benign_top_sites(args.benign_file, max_rows=args.benign_max_rows))
    if args.labeled_csv:
        explicit_batches.append(load_labeled_csv(args.labeled_csv))

    if explicit_batches:
        dataset_result = build_combined_dataset(explicit_batches)
    else:
        dataset_result = discover_and_load_datasets(args.datasets_dir, benign_max_rows=args.benign_max_rows)

    save_dataset_bundle(
        dataset_result,
        args.datasets_dir / "processed" / "combined_dataset.csv",
        args.datasets_dir / "processed" / "dataset_manifest.json",
    )

    train_and_evaluate(
        dataset_result=dataset_result,
        artifacts_dir=args.artifacts_dir,
        evaluation_dir=args.evaluation_dir,
        model_version=args.model_version,
        test_size=args.test_size,
        cv_folds=args.cv_folds,
        threshold=args.threshold,
    )


if __name__ == "__main__":
    main()
