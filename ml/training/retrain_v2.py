"""Retrain Phishing Guard v2.0.0 with real benign full-URLs (eliminating path-length bias).

Compares on the SAME leakage-free StratifiedGroupKFold(group=registrable_domain) split:
1. xgb_all_34              — XGBoost on all 34 features (diagnostic: exposes temporal HTTPS bias)
2. rf_scheme_agnostic_32   — RandomForest baseline excluding has_https/has_http
3. hgb_scheme_agnostic_32  — HistGradientBoosting excluding has_https/has_http
4. xgb_scheme_agnostic_32  — XGBoost (native TreeSHAP) excluding has_https/has_http

Why exclude has_https / has_http in v2.0.0?
- Modern PhishTank phishing URLs are ~95.7% HTTPS.
- Legacy public benign full-URL corpora (pdd_legitimate_benign) are ~36.8% HTTPS.
- Keeping has_https/has_http turns a dataset timestamp difference into a harmful
  `https:// = phishing` shortcut. Scheme-agnostic features force the model to rely
  on genuine lexical, structural, entropy, subdomain, TLD, token, IP, punycode, and
  brand-lookalike signals.

Safety: strictly offline feature extraction. Never visits live URLs.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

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
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from xgboost import XGBClassifier

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"
for p in (str(BACKEND_DIR), str(PROJECT_ROOT)):
    if p not in sys.path:
        sys.path.insert(0, p)

from app.services.explainer import ModelExplainer  # noqa: E402
from app.services.feature_extractor import FEATURE_NAMES, extract_features  # noqa: E402
from ml.training.dataset_loader import (  # noqa: E402
    build_combined_dataset,
    load_benign_top_sites,
    load_openphish_txt,
    load_phishtank_csv,
    save_dataset_bundle,
)
from ml.training.train import RANDOM_STATE, _split_train_test  # noqa: E402

MODEL_VERSION_V2 = "2.0.0"
SCHEME_AGNOSTIC_FEATURES = [f for f in FEATURE_NAMES if f not in ("has_https", "has_http")]

OOD_BENIGN_URLS = [
    "https://github.com",
    "https://github.com/scikit-learn/scikit-learn/issues",
    "https://docs.python.org/3/library/urllib.parse.html",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://stackoverflow.com/questions/12345/example",
]
OOD_PHISHING_URLS = [
    "https://secure-paypa1-login.example.xyz/account/verify",
    "http://192.0.2.10/login/confirm-password",
    "https://paypal.verify.example.top/auth/update",
    "https://xn--pple-43d.com/signin/billing",
]


def _metrics_dict(y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5) -> Dict[str, Any]:
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = (int(cm[0, 0]), int(cm[0, 1]), int(cm[1, 0]), int(cm[1, 1]))
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "false_positive_rate": round(float(fp / (fp + tn)) if (fp + tn) else 0.0, 4),
        "false_negative_rate": round(float(fn / (fn + tp)) if (fn + tp) else 0.0, 4),
        "confusion_matrix": [[tn, fp], [fn, tp]],
        "counts": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def _make_model(kind: str, scale_pos_weight: float) -> Pipeline:
    if kind == "rf":
        clf: Any = RandomForestClassifier(
            n_estimators=250,
            min_samples_leaf=2,
            class_weight="balanced",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        )
    elif kind == "hgb":
        clf = HistGradientBoostingClassifier(
            max_iter=300,
            learning_rate=0.06,
            max_depth=8,
            min_samples_leaf=20,
            l2_regularization=2.0,
            class_weight="balanced",
            random_state=RANDOM_STATE,
        )
    elif kind == "xgb":
        clf = XGBClassifier(
            n_estimators=300,
            learning_rate=0.06,
            max_depth=6,
            subsample=0.8,
            colsample_bytree=0.7,
            reg_lambda=2.0,
            scale_pos_weight=scale_pos_weight,
            eval_metric="logloss",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        )
    else:
        raise ValueError(f"Unknown kind: {kind}")

    return Pipeline([("imputer", SimpleImputer(strategy="median")), ("classifier", clf)])


def _run_cv(kind: str, X_train: pd.DataFrame, y_train: np.ndarray, g_train: pd.Series, folds: int = 5) -> Dict[str, Any]:
    sgkf = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=RANDOM_STATE)
    f1s, precs, recs, rocs = [], [], [], []
    for tr_idx, va_idx in sgkf.split(X_train, y_train, groups=g_train.values):
        neg = int((y_train[tr_idx] == 0).sum())
        pos = int((y_train[tr_idx] == 1).sum())
        pipe = _make_model(kind, neg / max(pos, 1))
        pipe.fit(X_train.iloc[tr_idx], y_train[tr_idx])
        probs = pipe.predict_proba(X_train.iloc[va_idx])[:, 1]
        m = _metrics_dict(y_train[va_idx], probs)
        f1s.append(m["f1_score"])
        precs.append(m["precision"])
        recs.append(m["recall"])
        rocs.append(m["roc_auc"])
    return {
        "folds": folds,
        "strategy": f"StratifiedGroupKFold(n_splits={folds})",
        "precision_mean": round(float(np.mean(precs)), 4),
        "precision_std": round(float(np.std(precs)), 4),
        "recall_mean": round(float(np.mean(recs)), 4),
        "recall_std": round(float(np.std(recs)), 4),
        "f1_mean": round(float(np.mean(f1s)), 4),
        "f1_std": round(float(np.std(f1s)), 4),
        "roc_auc_mean": round(float(np.mean(rocs)), 4),
        "roc_auc_std": round(float(np.std(rocs)), 4),
    }


def _ood_check(pipe: Pipeline, cols: List[str]) -> Dict[str, List[Dict[str, Any]]]:
    exp = ModelExplainer(pipe, cols)
    out: Dict[str, List[Dict[str, Any]]] = {"benign": [], "phishing_style": []}
    for grp, urls in (("benign", OOD_BENIGN_URLS), ("phishing_style", OOD_PHISHING_URLS)):
        for u in urls:
            feats = extract_features(u)
            row = pd.DataFrame([{k: feats[k] for k in cols}], columns=cols)
            p = float(pipe.predict_proba(row)[0, 1])
            e = exp.explain_row(feats, top_k=3)
            out[grp].append(
                {
                    "url": u,
                    "phishing_probability": round(p, 4),
                    "risk_score": int(round(p * 100)),
                    "top_contributions": [
                        {"feature": c["feature"], "contribution": round(c["contribution"], 3)}
                        for c in e.top_contributions
                    ],
                }
            )
    return out


def _render_report(payload: Dict[str, Any]) -> str:
    ds = payload["dataset_summary"]
    dist = payload["feature_distribution_check"]
    sel = payload["selected_model"]
    cm = payload["test_metrics"]["confusion_matrix"]
    lines = [
        "# Phishing Guard — v2.0.0 Full-URL Benign Retraining Report",
        "",
        f"- **Generated (UTC):** {payload['trained_at']}",
        f"- **Selected Model:** `{sel}` (v`{payload['model_version']}`)",
        f"- **Features Used:** `{payload['feature_count']}` (scheme-agnostic: `has_https`/`has_http` excluded to prevent temporal scheme bias)",
        f"- **Split Strategy:** `{payload['split_strategy']}` (domain overlap: `{payload['train_test_domain_overlap']}`)",
        f"- **Dataset:** {ds['final_records']} records across {ds['unique_registrable_domains']} unique registrable domains",
        f"- **Class Distribution:** `{ds['class_distribution']}`",
        "",
        "## Dataset Bias Check (Before Training)",
        "",
        "| Class | Count | HTTPS % | Path > 0 % | Path > 1 % | Query > 0 % |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
        f"| Legitimate (0) | {dist['0']['count']} | {dist['0']['https_pct']:.1%} | {dist['0']['path_gt0_pct']:.1%} | {dist['0']['path_gt1_pct']:.1%} | {dist['0']['query_gt0_pct']:.1%} |",
        f"| Phishing (1) | {dist['1']['count']} | {dist['1']['https_pct']:.1%} | {dist['1']['path_gt0_pct']:.1%} | {dist['1']['path_gt1_pct']:.1%} | {dist['1']['query_gt0_pct']:.1%} |",
        "",
        "## Model Comparison (Held-Out Test Set)",
        "",
        "| Model | Features | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | FP | FN | CV F1 (mean +/- std) |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, info in payload["all_models"].items():
        tm = info["test_metrics"]
        cv = info["cross_validation"]
        cm_i = tm["confusion_matrix"]
        cv_s = f"{cv['f1_mean']:.4f} +/- {cv['f1_std']:.4f}" if cv.get("folds", 0) > 0 else "diagnostic"
        mark = " (selected)" if name == sel else ""
        lines.append(
            f"| `{name}`{mark} | {info['feature_count']} | {tm['accuracy']:.4f} | {tm['precision']:.4f} | "
            f"{tm['recall']:.4f} | {tm['f1_score']:.4f} | {tm['roc_auc']:.4f} | {tm['pr_auc']:.4f} | "
            f"{cm_i[0][1]} | {cm_i[1][0]} | {cv_s} |"
        )

    lines.extend(
        [
            "",
            f"## Selected Model Confusion Matrix (`{sel}`)",
            "",
            "| | Predicted Legitimate (0) | Predicted Phishing (1) |",
            "| --- | ---: | ---: |",
            f"| **Actual Legitimate (0)** | TN = {cm[0][0]} | FP = {cm[0][1]} |",
            f"| **Actual Phishing (1)** | FN = {cm[1][0]} | TP = {cm[1][1]} |",
            "",
            "## Top Mean |Contribution| Features (Selected Model)",
            "",
            "| Feature | Mean |Contribution| |",
            "| --- | ---: |",
        ]
    )
    for item in payload["all_models"][sel]["top_contributions_global"]:
        lines.append(f"| `{item['feature']}` | {item['mean_abs_contribution']:.4f} |")

    lines.extend(
        [
            "",
            "## Out-of-Distribution Stress Check (Deep Benign & Phishing-Style URLs)",
            "",
            "| Model | Group | URL | Prob | Risk | Top Contributions |",
            "| --- | --- | --- | ---: | ---: | --- |",
        ]
    )
    for name in ("xgb_all_34", sel):
        if name not in payload["all_models"]:
            continue
        for grp in ("benign", "phishing_style"):
            for item in payload["all_models"][name]["ood_check"][grp]:
                top_s = ", ".join(f"`{c['feature']}`={c['contribution']:+.2f}" for c in item["top_contributions"])
                lines.append(
                    f"| `{name}` | {grp} | `{item['url']}` | {item['phishing_probability']:.3f} | "
                    f"{item['risk_score']} | {top_s} |"
                )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Retrain Phishing Guard v2.0.0 with full-URL benign dataset.")
    parser.add_argument("--tranco-max-rows", type=int, default=10000)
    parser.add_argument("--cv-folds", type=int, default=5)
    parser.add_argument("--promote", action="store_true", help="Promote winning v2 model to ml/artifacts/model.joblib")
    args = parser.parse_args()

    ds_dir = PROJECT_ROOT / "ml" / "datasets"
    batches = [
        load_phishtank_csv(ds_dir / "phishtank_online_valid.csv"),
        load_openphish_txt(ds_dir / "openphish_feed.txt"),
        load_benign_top_sites(ds_dir / "pdd_legitimate_benign.txt", source_name="pdd_legitimate_benign"),
        load_benign_top_sites(ds_dir / "tranco_top1m.csv", max_rows=args.tranco_max_rows, source_name="tranco_top1m_root"),
    ]
    ds = build_combined_dataset(batches, deduplicate_near=True)
    save_dataset_bundle(
        ds,
        ds_dir / "processed" / "combined_dataset_v2.csv",
        ds_dir / "processed" / "dataset_manifest_v2.json",
    )
    df = ds.dataframe
    print(
        f"[v2] Combined dataset: {ds.manifest['final_records']} records, "
        f"{ds.manifest['unique_registrable_domains']} domains, classes={ds.manifest['class_distribution']}",
        flush=True,
    )

    X_all = pd.DataFrame([extract_features(str(u)) for u in df["url"]], columns=FEATURE_NAMES, dtype=np.float64)
    y = df["label"].to_numpy(dtype=np.int64)
    groups = df["registrable_domain"].fillna("unknown").astype(str)

    dist: Dict[str, Dict[str, Any]] = {}
    for lbl in (0, 1):
        mask = y == lbl
        dist[str(lbl)] = {
            "count": int(mask.sum()),
            "https_pct": round(float((X_all.loc[mask, "has_https"] == 1).mean()), 4),
            "path_gt0_pct": round(float((X_all.loc[mask, "path_length"] > 0).mean()), 4),
            "path_gt1_pct": round(float((X_all.loc[mask, "path_length"] > 1).mean()), 4),
            "query_gt0_pct": round(float((X_all.loc[mask, "query_length"] > 0).mean()), 4),
        }
        print(f"[v2] Class {lbl}: {dist[str(lbl)]}", flush=True)

    train_idx, test_idx, split_strategy, overlap = _split_train_test(
        X_all, y, groups, test_size=0.2, random_state=RANDOM_STATE
    )
    y_train, y_test = y[train_idx], y[test_idx]
    g_train = groups.iloc[train_idx]
    neg = int((y_train == 0).sum())
    pos = int((y_train == 1).sum())
    spw = neg / max(pos, 1)

    experiments = [
        ("xgb_all_34", "xgb", list(FEATURE_NAMES), False),
        ("rf_scheme_agnostic_32", "rf", SCHEME_AGNOSTIC_FEATURES, True),
        ("hgb_scheme_agnostic_32", "hgb", SCHEME_AGNOSTIC_FEATURES, True),
        ("xgb_scheme_agnostic_32", "xgb", SCHEME_AGNOSTIC_FEATURES, True),
    ]

    all_models: Dict[str, Any] = {}
    trained_pipes: Dict[str, tuple[Pipeline, List[str]]] = {}

    for name, kind, cols, run_cv_flag in experiments:
        print(f"[v2] Training '{name}' ({len(cols)} features)...", flush=True)
        X_tr = X_all.iloc[train_idx][cols]
        X_te = X_all.iloc[test_idx][cols]
        cv_info = _run_cv(kind, X_tr, y_train, g_train, folds=args.cv_folds) if run_cv_flag else {"folds": 0, "strategy": "diagnostic_only"}
        pipe = _make_model(kind, spw)
        pipe.fit(X_tr, y_train)
        probs = pipe.predict_proba(X_te)[:, 1]
        tm = _metrics_dict(y_test, probs)

        exp = ModelExplainer(pipe, cols)
        _, _, contribs = exp.explain_matrix(X_te)
        global_c = [
            {"feature": f, "mean_abs_contribution": round(float(v), 4)}
            for f, v in sorted(zip(cols, np.mean(np.abs(contribs), axis=0)), key=lambda t: t[1], reverse=True)[:12]
        ]
        ood = _ood_check(pipe, cols)
        print(
            f"[v2] '{name}' -> F1={tm['f1_score']:.4f} P={tm['precision']:.4f} R={tm['recall']:.4f} "
            f"ROC={tm['roc_auc']:.4f} CM={tm['confusion_matrix']}",
            flush=True,
        )
        print(
            "     OOD benign risks:",
            [(item["url"].replace("https://", ""), item["risk_score"]) for item in ood["benign"]],
            flush=True,
        )
        print(
            "     OOD phish  risks:",
            [(item["url"].replace("https://", "").replace("http://", ""), item["risk_score"]) for item in ood["phishing_style"]],
            flush=True,
        )
        all_models[name] = {
            "feature_count": len(cols),
            "feature_names": cols,
            "test_metrics": tm,
            "cross_validation": cv_info,
            "top_contributions_global": global_c,
            "ood_check": ood,
        }
        trained_pipes[name] = (pipe, cols)

    # Select best among scheme-agnostic candidates by F1, then recall, then ROC-AUC.
    candidates = [k for k in all_models if k != "xgb_all_34"]
    selected = max(
        candidates,
        key=lambda k: (
            all_models[k]["test_metrics"]["f1_score"],
            all_models[k]["test_metrics"]["recall"],
            all_models[k]["test_metrics"]["roc_auc"],
        ),
    )
    sel_pipe, sel_cols = trained_pipes[selected]
    trained_at = datetime.now(timezone.utc).isoformat()

    dataset_summary = dict(ds.manifest)
    dataset_summary["train_records"] = int(len(train_idx))
    dataset_summary["test_records"] = int(len(test_idx))

    metrics_payload: Dict[str, Any] = {
        "selected_model": selected,
        "model_version": MODEL_VERSION_V2,
        "trained_at": trained_at,
        "feature_count": len(sel_cols),
        "feature_names": sel_cols,
        "threshold": 0.5,
        "split_strategy": split_strategy,
        "train_test_domain_overlap": int(overlap),
        "test_metrics": all_models[selected]["test_metrics"],
        "cross_validation": all_models[selected]["cross_validation"],
        "dataset_summary": dataset_summary,
        "feature_distribution_check": dist,
        "all_models": all_models,
    }

    eval_dir = PROJECT_ROOT / "ml" / "evaluation"
    artifacts_dir = PROJECT_ROOT / "ml" / "artifacts"
    eval_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    (eval_dir / "metrics_v2.json").write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")
    (eval_dir / "evaluation_report_v2.md").write_text(_render_report(metrics_payload), encoding="utf-8")

    # Always save standalone v2 artifact
    v2_path = artifacts_dir / "model_v2.joblib"
    joblib.dump(
        {
            "pipeline": sel_pipe,
            "model_name": selected,
            "model_version": MODEL_VERSION_V2,
            "feature_names": sel_cols,
            "threshold": 0.70,
            "trained_at": trained_at,
        },
        v2_path,
    )

    if args.promote:
        joblib.dump(
            {
                "pipeline": sel_pipe,
                "model_name": selected,
                "model_version": MODEL_VERSION_V2,
                "feature_names": sel_cols,
                "threshold": 0.70,
                "trained_at": trained_at,
            },
            artifacts_dir / "model.joblib",
        )
        metadata_payload = {
            "model_name": selected,
            "model_version": MODEL_VERSION_V2,
            "trained_at": trained_at,
            "feature_names": sel_cols,
            "feature_count": len(sel_cols),
            "excluded_features": ["has_https", "has_http"],
            "exclusion_reason": "Prevent temporal HTTPS shortcut bias between legacy benign full-URLs and modern HTTPS phishing feeds.",
            "preprocessing": {
                "imputer_strategy": "median",
                "offline_only": True,
                "deduplicate_near": True,
            },
            "threshold": 0.70,
            "split_strategy": split_strategy,
            "train_test_domain_overlap": int(overlap),
            "random_state": RANDOM_STATE,
            "dataset_manifest": ds.manifest,
        }
        (artifacts_dir / "model_metadata.json").write_text(json.dumps(metadata_payload, indent=2), encoding="utf-8")
        (eval_dir / "metrics.json").write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")
        print(f"[v2] PROMOTED '{selected}' v{MODEL_VERSION_V2} -> model.joblib, model_metadata.json, metrics.json", flush=True)
    else:
        print(f"[v2] Saved '{selected}' v{MODEL_VERSION_V2} -> {v2_path.name}", flush=True)


if __name__ == "__main__":
    main()
