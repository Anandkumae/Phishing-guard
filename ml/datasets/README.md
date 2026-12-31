# Datasets Directory

Place **public** dataset feed files in this directory before running training.
**Never visit or scrape live phishing websites.**

Supported auto-discovered filename patterns:
- `*phishtank*.csv` — PhishTank verified phishing CSV (`url` column required)
- `*openphish*.txt` — OpenPhish plain-text feed (one URL per line)
- `*phishing*.txt` — Additional plain-text phishing URL feeds
- `*tranco*.csv`, `*top*.csv`, `*benign*.csv`, `*benign*.txt` — Benign domains or full-URL feeds (`rank,domain` CSV or one domain/URL per line)
- `*labeled*.csv` — Generic labeled CSV (`url,label` where `0` = legitimate, `1` = phishing)

Recommended public sources used for `v2.0.0` (balanced root + deep-path URLs):
- PhishTank (`phishtank_online_valid.csv`) — phishing full URLs
- OpenPhish (`openphish_feed.txt`) — phishing full URLs
- Tranco Top-1M (`tranco_top1m.csv`) — benign root domains (capped during training)
- Benign full-URL feed (`pdd_legitimate_benign.txt`) — legitimate URLs with paths/articles to prevent path-length bias

Processed outputs written automatically into `processed/` (gitignored):
- `processed/combined_dataset.csv` / `processed/dataset_manifest.json` (`train.py`)
- `processed/combined_dataset_v2.csv` / `processed/dataset_manifest_v2.json` (`retrain_v2.py`)
