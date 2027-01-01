# Phishing Guard — v2.0.0 Full-URL Benign Retraining Report

- **Generated (UTC):** 2027-01-01T11:08:43.085335+00:00
- **Selected Model:** `hgb_scheme_agnostic_32` (v`2.0.0-candidate-10fc7389-89be-40da-9ffe-3ea3cf3a8293`)
- **Features Used:** `32` (scheme-agnostic: `has_https`/`has_http` excluded to prevent temporal scheme bias)
- **Split Strategy:** `StratifiedGroupKFold(n_splits=5, group=registrable_domain)` (domain overlap: `0`)
- **Dataset:** 76815 records across 25514 unique registrable domains
- **Class Distribution:** `{'0': 39373, '1': 37442}`

## Dataset Bias Check (Before Training)

| Class | Count | HTTPS % | Path > 0 % | Path > 1 % | Query > 0 % |
| --- | ---: | ---: | ---: | ---: | ---: |
| Legitimate (0) | 39373 | 51.9% | 74.6% | 70.9% | 2.0% |
| Phishing (1) | 37442 | 95.7% | 96.6% | 75.3% | 13.2% |

## Model Comparison (Held-Out Test Set)

| Model | Features | Accuracy | Precision | Recall | F1 | ROC-AUC | PR-AUC | FP | FN | CV F1 (mean +/- std) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `xgb_all_34` | 34 | 0.9599 | 0.9599 | 0.9578 | 0.9588 | 0.9928 | 0.9932 | 300 | 316 | diagnostic |
| `rf_scheme_agnostic_32` | 32 | 0.9381 | 0.9573 | 0.9137 | 0.9350 | 0.9849 | 0.9850 | 305 | 646 | 0.9140 +/- 0.0359 |
| `hgb_scheme_agnostic_32` (selected) | 32 | 0.9464 | 0.9563 | 0.9327 | 0.9444 | 0.9873 | 0.9882 | 319 | 504 | 0.9166 +/- 0.0344 |
| `xgb_scheme_agnostic_32` | 32 | 0.9437 | 0.9552 | 0.9280 | 0.9414 | 0.9869 | 0.9877 | 326 | 539 | 0.9152 +/- 0.0342 |

## Selected Model Confusion Matrix (`hgb_scheme_agnostic_32`)

| | Predicted Legitimate (0) | Predicted Phishing (1) |
| --- | ---: | ---: |
| **Actual Legitimate (0)** | TN = 7556 | FP = 319 |
| **Actual Phishing (1)** | FN = 504 | TP = 6984 |

## Top Mean |Contribution| Features (Selected Model)

| Feature | Mean |Contribution| |
| --- | ---: |
| `path_length` | 20.6377 |
| `brand_min_edit_distance` | 12.4198 |
| `tld_is_common_legit` | 6.7269 |
| `hostname_entropy` | 5.9066 |
| `subdomain_count` | 5.5986 |
| `tld_length` | 4.8694 |
| `longest_token_length` | 4.8402 |
| `digit_ratio` | 4.8208 |
| `url_length` | 4.8042 |
| `url_entropy` | 4.3607 |
| `brand_max_similarity` | 3.7478 |
| `special_char_count` | 3.7433 |

## Out-of-Distribution Stress Check (Deep Benign & Phishing-Style URLs)

| Model | Group | URL | Prob | Risk | Top Contributions |
| --- | --- | --- | ---: | ---: | --- |
| `xgb_all_34` | benign | `https://github.com` | 0.001 | 0 | `path_length`=-2.34, `hostname_entropy`=-0.85, `hostname_length`=-0.80 |
| `xgb_all_34` | benign | `https://github.com/scikit-learn/scikit-learn/issues` | 0.013 | 1 | `hostname_entropy`=-1.30, `hostname_length`=-0.88, `path_length`=-0.77 |
| `xgb_all_34` | benign | `https://docs.python.org/3/library/urllib.parse.html` | 0.147 | 15 | `path_length`=-0.94, `hostname_length`=-0.71, `has_https`=+0.57 |
| `xgb_all_34` | benign | `https://en.wikipedia.org/wiki/Phishing` | 0.011 | 1 | `brand_max_similarity`=-0.99, `hostname_entropy`=-0.70, `tld_is_common_legit`=-0.70 |
| `xgb_all_34` | benign | `https://stackoverflow.com/questions/12345/example` | 0.247 | 25 | `brand_min_edit_distance`=-0.83, `has_https`=+0.57, `digit_count`=-0.53 |
| `xgb_all_34` | phishing_style | `https://secure-paypa1-login.example.xyz/account/verify` | 0.998 | 100 | `hostname_length`=+1.33, `tld_is_common_legit`=+1.31, `suspicious_token_count`=+1.00 |
| `xgb_all_34` | phishing_style | `http://192.0.2.10/login/confirm-password` | 0.809 | 81 | `has_https`=-1.58, `suspicious_token_count`=+1.06, `subdomain_count`=+0.99 |
| `xgb_all_34` | phishing_style | `https://paypal.verify.example.top/auth/update` | 0.982 | 98 | `tld_is_common_legit`=+1.29, `suspicious_token_count`=+0.90, `hostname_length`=+0.75 |
| `xgb_all_34` | phishing_style | `https://xn--pple-43d.com/signin/billing` | 0.847 | 85 | `suspicious_token_count`=+1.07, `tld_is_common_legit`=-0.47, `has_https`=+0.47 |
| `hgb_scheme_agnostic_32` | benign | `https://github.com` | 0.001 | 0 | `path_length`=-26.36, `brand_min_edit_distance`=+25.12, `subdomain_count`=+14.54 |
| `hgb_scheme_agnostic_32` | benign | `https://github.com/scikit-learn/scikit-learn/issues` | 0.013 | 1 | `brand_min_edit_distance`=+30.22, `brand_max_similarity`=+26.96, `hostname_entropy`=-25.29 |
| `hgb_scheme_agnostic_32` | benign | `https://docs.python.org/3/library/urllib.parse.html` | 0.022 | 2 | `longest_token_length`=-14.09, `brand_min_edit_distance`=+13.61, `special_char_count`=+9.84 |
| `hgb_scheme_agnostic_32` | benign | `https://en.wikipedia.org/wiki/Phishing` | 0.007 | 1 | `brand_min_edit_distance`=-12.12, `path_length`=+9.32, `special_char_count`=+7.51 |
| `hgb_scheme_agnostic_32` | benign | `https://stackoverflow.com/questions/12345/example` | 0.152 | 15 | `brand_min_edit_distance`=-24.05, `subdomain_count`=+14.74, `url_entropy`=+9.88 |
| `hgb_scheme_agnostic_32` | phishing_style | `https://secure-paypa1-login.example.xyz/account/verify` | 0.995 | 100 | `longest_token_length`=-29.41, `tld_length`=+14.95, `suspicious_token_count`=+14.88 |
| `hgb_scheme_agnostic_32` | phishing_style | `http://192.0.2.10/login/confirm-password` | 0.919 | 92 | `suspicious_token_count`=+15.49, `path_length`=-14.79, `brand_min_edit_distance`=-13.62 |
| `hgb_scheme_agnostic_32` | phishing_style | `https://paypal.verify.example.top/auth/update` | 0.982 | 98 | `longest_token_length`=-19.82, `suspicious_token_count`=+16.44, `tld_is_common_legit`=+16.21 |
| `hgb_scheme_agnostic_32` | phishing_style | `https://xn--pple-43d.com/signin/billing` | 0.395 | 39 | `longest_token_length`=-27.40, `brand_min_edit_distance`=+18.09, `suspicious_token_count`=+16.27 |
