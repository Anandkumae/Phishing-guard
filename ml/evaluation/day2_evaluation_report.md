# Phishing Guard — Day 2 Model Evaluation & Explainability Report

- **Generated (UTC):** 2026-12-31T07:33:11.559423+00:00
- **Dataset:** `ml/datasets/processed/combined_dataset.csv` (77437 records, held-out test: 15487)
- **Split Strategy:** `StratifiedGroupKFold(n_splits=5, group=registrable_domain)` (domain overlap: `0`)

## Model Comparison (Held-Out Test Set)

| Model | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | FP | FN | Explainer | Max Additivity Err |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| `day1_hgb_v1` | 0.9985 | 0.9997 | 0.9972 | 0.9985 | 0.9992 | 0.9994 | 2 | 21 | `hgb_tree_path_saabas` | 0.00e+00 |
| `hgb_regularized_subsampled` | 0.9985 | 0.9999 | 0.9971 | 0.9985 | 0.9991 | 0.9993 | 1 | 22 | `hgb_tree_path_saabas` | 0.00e+00 |
| `xgboost_treeshap` | 0.9985 | 0.9999 | 0.9971 | 0.9985 | 0.9990 | 0.9993 | 1 | 22 | `xgboost_treeshap` | 5.72e-06 |

## Model Details: `day1_hgb_v1`

### Threshold Sweep (Held-Out Test Set)

| Threshold | Precision | Recall | F1 | FPR | FNR | FP | FN |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.20 | 0.9991 | 0.9973 | 0.9982 | 0.0009 | 0.0027 | 7 | 20 |
| 0.30 | 0.9992 | 0.9973 | 0.9983 | 0.0008 | 0.0027 | 6 | 20 |
| 0.40 | 0.9993 | 0.9973 | 0.9983 | 0.0006 | 0.0027 | 5 | 20 |
| 0.50 | 0.9997 | 0.9972 | 0.9985 | 0.0003 | 0.0028 | 2 | 21 |
| 0.60 | 0.9999 | 0.9968 | 0.9983 | 0.0001 | 0.0032 | 1 | 24 |
| 0.70 | 0.9999 | 0.9967 | 0.9983 | 0.0001 | 0.0033 | 1 | 25 |
| 0.80 | 0.9999 | 0.9965 | 0.9982 | 0.0001 | 0.0035 | 1 | 26 |

### Risk Score Policy Buckets (0–29 Low / 30–69 Suspicious / 70–100 High)

| Bucket | Total | Actual Legitimate | Actual Phishing |
| --- | ---: | ---: | ---: |
| 0–29 (Low risk) | 8013 | 7993 | 20 |
| 30–69 (Suspicious) | 10 | 5 | 5 |
| 70–100 (High risk) | 7464 | 1 | 7463 |

### False Positive / False Negative Analysis

- False positives: **2** (fraction with `path_length > 0`: 0.0%)
- False negatives: **21** (fraction with `path_length == 0`: 100.0%, HTTPS: 100.0%, common TLD: 76.2%)

Top features by mean absolute per-URL contribution:

| Feature | Mean |Contribution| |
| --- | ---: |
| `path_length` | 38.96547 |
| `tld_length` | 7.18487 |
| `url_length` | 6.83103 |
| `brand_min_edit_distance` | 5.63472 |
| `subdomain_count` | 3.28965 |
| `hostname_length` | 3.05487 |
| `digit_ratio` | 3.05343 |
| `longest_token_length` | 2.69208 |

### Out-of-Distribution Stress Check (Diagnostic Only — Not Headline Metric)

| Group | URL | Phishing Prob | Risk Score | Top Feature | Contribution |
| --- | --- | ---: | ---: | --- | ---: |
| benign_deep_urls | `https://github.com/scikit-learn/scikit-learn/issues` | 0.9999 | 100 | `path_length` | 9.7220 |
| benign_deep_urls | `https://docs.python.org/3/library/urllib.parse.html` | 0.9999 | 100 | `path_length` | 9.7220 |
| benign_deep_urls | `https://en.wikipedia.org/wiki/Phishing` | 0.9999 | 100 | `path_length` | 9.7220 |
| benign_deep_urls | `https://stackoverflow.com/questions/12345/example` | 0.9999 | 100 | `path_length` | 9.7220 |
| phishing_style_urls | `https://secure-paypa1-login.example.xyz/account/verify` | 0.9999 | 100 | `path_length` | 9.7220 |
| phishing_style_urls | `http://192.0.2.10/login/confirm-password` | 0.9999 | 100 | `path_length` | 9.7220 |
| phishing_style_urls | `https://paypal.verify.example.top/auth/update` | 0.9999 | 100 | `path_length` | 9.7220 |
| phishing_style_urls | `https://xn--pple-43d.com/signin/billing` | 0.9999 | 100 | `path_length` | 9.7220 |

## Model Details: `hgb_regularized_subsampled`

### Threshold Sweep (Held-Out Test Set)

| Threshold | Precision | Recall | F1 | FPR | FNR | FP | FN |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.20 | 0.9987 | 0.9973 | 0.9980 | 0.0013 | 0.0027 | 10 | 20 |
| 0.30 | 0.9997 | 0.9972 | 0.9985 | 0.0003 | 0.0028 | 2 | 21 |
| 0.40 | 0.9999 | 0.9972 | 0.9985 | 0.0001 | 0.0028 | 1 | 21 |
| 0.50 | 0.9999 | 0.9971 | 0.9985 | 0.0001 | 0.0029 | 1 | 22 |
| 0.60 | 0.9999 | 0.9967 | 0.9983 | 0.0001 | 0.0033 | 1 | 25 |
| 0.70 | 0.9999 | 0.9964 | 0.9981 | 0.0001 | 0.0036 | 1 | 27 |
| 0.80 | 1.0000 | 0.9963 | 0.9981 | 0.0000 | 0.0037 | 0 | 28 |

### Risk Score Policy Buckets (0–29 Low / 30–69 Suspicious / 70–100 High)

| Bucket | Total | Actual Legitimate | Actual Phishing |
| --- | ---: | ---: | ---: |
| 0–29 (Low risk) | 8018 | 7997 | 21 |
| 30–69 (Suspicious) | 7 | 1 | 6 |
| 70–100 (High risk) | 7462 | 1 | 7461 |

### False Positive / False Negative Analysis

- False positives: **1** (fraction with `path_length > 0`: 0.0%)
- False negatives: **22** (fraction with `path_length == 0`: 100.0%, HTTPS: 100.0%, common TLD: 68.2%)

Top features by mean absolute per-URL contribution:

| Feature | Mean |Contribution| |
| --- | ---: |
| `path_length` | 27.76418 |
| `subdomain_count` | 15.31584 |
| `path_depth` | 12.55468 |
| `url_length` | 6.46592 |
| `url_entropy` | 4.87359 |
| `tld_length` | 4.52793 |
| `digit_ratio` | 3.60871 |
| `hostname_length` | 3.58519 |

### Out-of-Distribution Stress Check (Diagnostic Only — Not Headline Metric)

| Group | URL | Phishing Prob | Risk Score | Top Feature | Contribution |
| --- | --- | ---: | ---: | --- | ---: |
| benign_deep_urls | `https://github.com/scikit-learn/scikit-learn/issues` | 0.9998 | 100 | `subdomain_count` | -16.6363 |
| benign_deep_urls | `https://docs.python.org/3/library/urllib.parse.html` | 0.9999 | 100 | `subdomain_count` | 28.0876 |
| benign_deep_urls | `https://en.wikipedia.org/wiki/Phishing` | 0.9999 | 100 | `subdomain_count` | 29.2880 |
| benign_deep_urls | `https://stackoverflow.com/questions/12345/example` | 0.9998 | 100 | `subdomain_count` | -16.7814 |
| phishing_style_urls | `https://secure-paypa1-login.example.xyz/account/verify` | 0.9999 | 100 | `subdomain_count` | 28.0321 |
| phishing_style_urls | `http://192.0.2.10/login/confirm-password` | 0.9999 | 100 | `subdomain_count` | -17.0109 |
| phishing_style_urls | `https://paypal.verify.example.top/auth/update` | 0.9999 | 100 | `subdomain_count` | 29.2324 |
| phishing_style_urls | `https://xn--pple-43d.com/signin/billing` | 0.9998 | 100 | `subdomain_count` | -16.7737 |

## Model Details: `xgboost_treeshap`

### Threshold Sweep (Held-Out Test Set)

| Threshold | Precision | Recall | F1 | FPR | FNR | FP | FN |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0.20 | 0.9993 | 0.9973 | 0.9983 | 0.0006 | 0.0027 | 5 | 20 |
| 0.30 | 0.9995 | 0.9973 | 0.9984 | 0.0005 | 0.0027 | 4 | 20 |
| 0.40 | 0.9996 | 0.9972 | 0.9984 | 0.0004 | 0.0028 | 3 | 21 |
| 0.50 | 0.9999 | 0.9971 | 0.9985 | 0.0001 | 0.0029 | 1 | 22 |
| 0.60 | 0.9999 | 0.9965 | 0.9982 | 0.0001 | 0.0035 | 1 | 26 |
| 0.70 | 0.9999 | 0.9964 | 0.9981 | 0.0001 | 0.0036 | 1 | 27 |
| 0.80 | 1.0000 | 0.9960 | 0.9980 | 0.0000 | 0.0040 | 0 | 30 |

### Risk Score Policy Buckets (0–29 Low / 30–69 Suspicious / 70–100 High)

| Bucket | Total | Actual Legitimate | Actual Phishing |
| --- | ---: | ---: | ---: |
| 0–29 (Low risk) | 8015 | 7995 | 20 |
| 30–69 (Suspicious) | 10 | 3 | 7 |
| 70–100 (High risk) | 7462 | 1 | 7461 |

### False Positive / False Negative Analysis

- False positives: **1** (fraction with `path_length > 0`: 0.0%)
- False negatives: **22** (fraction with `path_length == 0`: 100.0%, HTTPS: 100.0%, common TLD: 68.2%)

Top features by mean absolute per-URL contribution:

| Feature | Mean |Contribution| |
| --- | ---: |
| `path_length` | 4.37437 |
| `path_depth` | 1.21016 |
| `subdomain_count` | 0.76220 |
| `url_length` | 0.68873 |
| `tld_length` | 0.43388 |
| `dot_count` | 0.34581 |
| `hostname_length` | 0.29571 |
| `url_entropy` | 0.26154 |

### Out-of-Distribution Stress Check (Diagnostic Only — Not Headline Metric)

| Group | URL | Phishing Prob | Risk Score | Top Feature | Contribution |
| --- | --- | ---: | ---: | --- | ---: |
| benign_deep_urls | `https://github.com/scikit-learn/scikit-learn/issues` | 0.9999 | 100 | `path_length` | 6.2320 |
| benign_deep_urls | `https://docs.python.org/3/library/urllib.parse.html` | 1.0000 | 100 | `path_length` | 5.4032 |
| benign_deep_urls | `https://en.wikipedia.org/wiki/Phishing` | 1.0000 | 100 | `path_length` | 5.3035 |
| benign_deep_urls | `https://stackoverflow.com/questions/12345/example` | 0.9999 | 100 | `path_length` | 5.9302 |
| phishing_style_urls | `https://secure-paypa1-login.example.xyz/account/verify` | 1.0000 | 100 | `path_length` | 4.8418 |
| phishing_style_urls | `http://192.0.2.10/login/confirm-password` | 1.0000 | 100 | `path_length` | 4.4585 |
| phishing_style_urls | `https://paypal.verify.example.top/auth/update` | 1.0000 | 100 | `path_length` | 5.0457 |
| phishing_style_urls | `https://xn--pple-43d.com/signin/billing` | 0.9998 | 100 | `path_length` | 6.1412 |
