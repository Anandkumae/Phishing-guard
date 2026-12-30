# Datasets Directory

Place **public** dataset feed files in this directory before running training.
**Never visit or scrape live phishing websites.**

Supported auto-discovered filename patterns:
- `*phishtank*.csv` — PhishTank verified phishing CSV (`url` column required)
- `*openphish*.txt` — OpenPhish plain-text feed (one URL per line)
- `*phishing*.txt` — Additional plain-text phishing URL feeds
- `*tranco*.csv`, `*top*.csv`, `*benign*.csv`, `*benign*.txt` — Benign top-sites datasets (`rank,domain` CSV or one domain/URL per line)
- `*labeled*.csv` — Generic labeled CSV (`url,label` where `0` = legitimate, `1` = phishing)

Processed outputs written automatically by `ml/training/train.py`:
- `processed/combined_dataset.csv`
- `processed/dataset_manifest.json`
