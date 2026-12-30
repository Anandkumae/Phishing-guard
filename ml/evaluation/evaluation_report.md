# Phishing Guard — Day 1 Model Evaluation Report

- **Generated (UTC):** 2026-12-29T10:12:33.378293+00:00
- **Model Version:** `1.0.0`
- **Selected Model:** `hist_gradient_boosting` (selection criterion: F1-score, tie-breaker: recall)
- **Split Strategy:** `StratifiedGroupKFold(n_splits=5, group=registrable_domain)`
- **Domain Overlap (Train vs Test):** `0`
- **Features Used:** `34`
- **Threshold:** `0.5`

## Dataset Summary

- Final deduplicated records: **77437**
- Train records: **61950** | Test records: **15487**
- Unique registrable domains: **43192**
- Class distribution (0=legitimate, 1=phishing): `{'0': 39995, '1': 37442}`
- Exact duplicates removed: **79**
- Near-duplicates removed (host+path): **2876**
- Conflicting-label URLs removed: **2**

### Sources

| Source | Type | Label | Collected | Raw Rows | Accepted | Malformed | Missing URL | Invalid Label |
| --- | --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| phishtank | csv | 1 | 2026-12-29 | 40100 | 40094 | 6 | 0 | 0 |
| openphish | txt | 1 | 2026-12-29 | 300 | 300 | 0 | 0 | 0 |
| tranco_top1m | csv | 0 | 2026-12-29 | 40000 | 40000 | 0 | 0 | 0 |

## Model Comparison (Held-Out Test Set)

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | FPR | FNR | CV F1 (mean +/- std) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `random_forest` | 0.9983 | 0.9999 | 0.9967 | 0.9983 | 0.9992 | 0.9994 | 0.0001 | 0.0033 | 0.9975 +/- 0.0006 |
| `hist_gradient_boosting` (selected) | 0.9985 | 0.9997 | 0.9972 | 0.9985 | 0.9992 | 0.9994 | 0.0003 | 0.0028 | 0.9976 +/- 0.0003 |

## Selected Model Confusion Matrix (`hist_gradient_boosting`)

| | Predicted Legitimate (0) | Predicted Phishing (1) |
| --- | ---: | ---: |
| **Actual Legitimate (0)** | TN = 7997 | FP = 2 |
| **Actual Phishing (1)** | FN = 21 | TP = 7467 |

## Known Limitations & Bias Warnings

- Path-distribution bias detected: only 0.0% of legitimate URLs have non-root paths vs 75.3% of phishing URLs. Add legitimate deep-path URLs (e.g. from Common Crawl / curated benign URL lists) before production deployment to reduce false positives on deep benign links.

## Top Feature Importances (Baseline Random Forest)

| Feature | Importance |
| --- | ---: |
| `path_length` | 0.30107 |
| `path_depth` | 0.13937 |
| `subdomain_count` | 0.10671 |
| `url_length` | 0.08601 |
| `url_entropy` | 0.07155 |
| `dot_count` | 0.07133 |
| `hostname_length` | 0.03979 |
| `digit_ratio` | 0.02844 |
| `hostname_entropy` | 0.02756 |
| `digit_count` | 0.02585 |
| `special_char_count` | 0.01794 |
| `brand_min_edit_distance` | 0.01456 |
| `brand_max_similarity` | 0.01331 |
| `longest_token_length` | 0.01256 |
| `tld_length` | 0.01056 |
