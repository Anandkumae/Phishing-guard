"""Dataset loader and normalization pipeline for PhishTank, OpenPhish, and benign top-sites.

Safety rule:
- This module ONLY reads local CSV or plain-text dataset files.
- It NEVER visits or fetches candidate phishing URLs inside datasets.
"""

from __future__ import annotations

import csv
import json
import sys
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import pandas as pd

# Allow importing backend feature_extractor without duplicating URL parsing logic.
PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.services.feature_extractor import parse_url_safe  # noqa: E402

VALID_LABELS = {0, 1}
LABEL_DEFINITIONS = {
    0: "legitimate",
    1: "phishing",
}


@dataclass
class SourceStats:
    """Provenance and quality metrics captured for each loaded dataset file."""

    source_name: str
    source_type: str
    file_path: str
    label: Optional[int]
    collected_at: str
    raw_rows: int = 0
    accepted_rows: int = 0
    malformed_rows: int = 0
    missing_url_rows: int = 0
    invalid_label_rows: int = 0
    notes: List[str] = field(default_factory=list)


@dataclass
class DatasetBuildResult:
    """Combined deduplicated dataset plus provenance manifest."""

    dataframe: pd.DataFrame
    manifest: Dict[str, object]


def _display_path(path: Path) -> str:
    """Return a repo-relative POSIX path to avoid leaking local filesystem directories."""
    resolved = path.resolve()
    try:
        return resolved.relative_to(PROJECT_ROOT.resolve()).as_posix()
    except ValueError:
        return path.name


def _file_collection_date(path: Path, explicit_date: Optional[str] = None) -> str:
    if explicit_date:
        return explicit_date
    mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    return mtime.strftime("%Y-%m-%d")


def _validate_and_normalize_url(raw_url: str, assume_https_for_bare_domain: bool = False) -> Optional[str]:
    """Validate and normalize a URL string without making any network requests.

    Returns normalized URL string or None if malformed/unusable.
    """
    if not isinstance(raw_url, str):
        return None

    candidate = raw_url.strip()
    if not candidate or candidate.startswith("#"):
        return None
    if any(ch.isspace() for ch in candidate):
        return None

    if "://" not in candidate and assume_https_for_bare_domain:
        candidate = f"https://{candidate}"

    try:
        parsed = parse_url_safe(candidate)
    except ValueError:
        return None

    host = parsed.ascii_hostname or parsed.hostname
    if not host or "." not in host:
        # Allow raw IPv4/IPv6 hosts; reject bare non-domain garbage tokens.
        if not parsed.has_ip:
            return None

    if parsed.invalid_port:
        return None

    if not parsed.explicit_scheme:
        scheme = "https" if assume_https_for_bare_domain else "http"
        return f"{scheme}://{parsed.normalized_url}"

    return parsed.normalized_url


def _near_duplicate_key(url: str) -> str:
    """Build a canonical key (host + lower path without trailing slash) to flag near-duplicates."""
    try:
        parsed = parse_url_safe(url)
    except ValueError:
        return url.lower().strip()
    path = parsed.path.rstrip("/").lower()
    host = (parsed.ascii_hostname or parsed.hostname).lower()
    return f"{host}{path}"


def _parse_label(raw_value: object) -> Optional[int]:
    """Strictly parse label values into 0 (legitimate) or 1 (phishing)."""
    if raw_value is None or (isinstance(raw_value, float) and pd.isna(raw_value)):
        return None
    text = str(raw_value).strip().lower()
    if text in {"0", "legitimate", "benign", "safe", "ham"}:
        return 0
    if text in {"1", "phishing", "phish", "malicious"}:
        return 1
    return None


def _build_record(
    url: str,
    label: int,
    source_name: str,
    collected_at: str,
) -> Dict[str, object]:
    parsed = parse_url_safe(url)
    return {
        "url": url,
        "label": int(label),
        "source": source_name,
        "collected_at": collected_at,
        "registrable_domain": parsed.registrable_domain or parsed.ascii_hostname or parsed.hostname,
        "near_dup_key": _near_duplicate_key(url),
    }


def load_phishtank_csv(
    file_path: Path,
    collected_at: Optional[str] = None,
    verified_only: bool = False,
) -> Tuple[List[Dict[str, object]], SourceStats]:
    """Load a PhishTank CSV feed (expects a 'url' column)."""
    path = Path(file_path)
    stats = SourceStats(
        source_name="phishtank",
        source_type="csv",
        file_path=_display_path(path),
        label=1,
        collected_at=_file_collection_date(path, collected_at),
    )
    records: List[Dict[str, object]] = []

    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames or "url" not in {f.strip().lower() for f in reader.fieldnames if f}:
            raise ValueError(f"PhishTank CSV {path} must contain a 'url' column.")

        # Case-insensitive column lookup
        col_map = {f.strip().lower(): f for f in reader.fieldnames if f}
        url_col = col_map["url"]
        verified_col = col_map.get("verified")
        sub_time_col = col_map.get("submission_time")

        for row in reader:
            stats.raw_rows += 1
            if verified_only and verified_col:
                if str(row.get(verified_col, "")).strip().lower() not in {"yes", "true", "1"}:
                    continue
            raw_url = row.get(url_col)
            if not raw_url or not str(raw_url).strip():
                stats.missing_url_rows += 1
                continue
            norm = _validate_and_normalize_url(str(raw_url), assume_https_for_bare_domain=False)
            if norm is None:
                stats.malformed_rows += 1
                continue
            row_date = stats.collected_at
            if sub_time_col and row.get(sub_time_col):
                row_date = str(row[sub_time_col]).strip()[:10] or stats.collected_at
            records.append(_build_record(norm, 1, stats.source_name, row_date))
            stats.accepted_rows += 1

    return records, stats


def load_openphish_txt(
    file_path: Path,
    collected_at: Optional[str] = None,
    source_name: str = "openphish",
    label: int = 1,
) -> Tuple[List[Dict[str, object]], SourceStats]:
    """Load a plain-text URL feed (one URL per line), such as OpenPhish feed.txt."""
    if label not in VALID_LABELS:
        raise ValueError(f"Invalid label {label}; must be 0 or 1.")
    path = Path(file_path)
    stats = SourceStats(
        source_name=source_name,
        source_type="txt",
        file_path=_display_path(path),
        label=label,
        collected_at=_file_collection_date(path, collected_at),
    )
    records: List[Dict[str, object]] = []

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            stats.raw_rows += 1
            norm = _validate_and_normalize_url(stripped, assume_https_for_bare_domain=(label == 0))
            if norm is None:
                stats.malformed_rows += 1
                continue
            records.append(_build_record(norm, label, source_name, stats.collected_at))
            stats.accepted_rows += 1

    return records, stats


def load_benign_top_sites(
    file_path: Path,
    collected_at: Optional[str] = None,
    max_rows: Optional[int] = None,
    source_name: str = "top_sites_benign",
) -> Tuple[List[Dict[str, object]], SourceStats]:
    """Load benign top-sites dataset from CSV (rank,domain or headered CSV) or plain text."""
    path = Path(file_path)
    suffix = path.suffix.lower()
    stats = SourceStats(
        source_name=source_name,
        source_type=suffix.lstrip(".") or "txt",
        file_path=_display_path(path),
        label=0,
        collected_at=_file_collection_date(path, collected_at),
    )
    records: List[Dict[str, object]] = []

    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        if suffix == ".csv":
            reader = csv.reader(handle)
            for idx, row in enumerate(reader):
                if max_rows is not None and stats.accepted_rows >= max_rows:
                    break
                if not row:
                    continue
                # Detect header row on first line
                if idx == 0 and any(cell.strip().lower() in {"domain", "url", "host", "website", "rank"} for cell in row):
                    continue
                stats.raw_rows += 1
                raw_val = ""
                if len(row) == 1:
                    raw_val = row[0].strip()
                elif len(row) >= 2:
                    # Common Tranco / Umbrella / Majestic format: rank,domain
                    raw_val = row[1].strip() if row[0].strip().isdigit() else row[0].strip()
                if not raw_val:
                    stats.missing_url_rows += 1
                    continue
                norm = _validate_and_normalize_url(raw_val, assume_https_for_bare_domain=True)
                if norm is None:
                    stats.malformed_rows += 1
                    continue
                records.append(_build_record(norm, 0, source_name, stats.collected_at))
                stats.accepted_rows += 1
        else:
            for line in handle:
                if max_rows is not None and stats.accepted_rows >= max_rows:
                    break
                stripped = line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                stats.raw_rows += 1
                norm = _validate_and_normalize_url(stripped, assume_https_for_bare_domain=True)
                if norm is None:
                    stats.malformed_rows += 1
                    continue
                records.append(_build_record(norm, 0, source_name, stats.collected_at))
                stats.accepted_rows += 1

    return records, stats


def load_labeled_csv(
    file_path: Path,
    url_column: str = "url",
    label_column: str = "label",
    source_name: Optional[str] = None,
    collected_at: Optional[str] = None,
) -> Tuple[List[Dict[str, object]], SourceStats]:
    """Load a generic labeled CSV file with strict label validation (0 or 1)."""
    path = Path(file_path)
    src = source_name or path.stem
    stats = SourceStats(
        source_name=src,
        source_type="csv",
        file_path=_display_path(path),
        label=None,
        collected_at=_file_collection_date(path, collected_at),
    )
    records: List[Dict[str, object]] = []

    with path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.DictReader(handle)
        if not reader.fieldnames:
            raise ValueError(f"CSV file {path} has no header row.")
        col_map = {f.strip().lower(): f for f in reader.fieldnames if f}
        if url_column.lower() not in col_map or label_column.lower() not in col_map:
            raise ValueError(
                f"CSV file {path} must contain '{url_column}' and '{label_column}' columns."
            )
        u_col = col_map[url_column.lower()]
        l_col = col_map[label_column.lower()]
        s_col = col_map.get("source")
        d_col = col_map.get("collected_at")

        for row in reader:
            stats.raw_rows += 1
            raw_url = row.get(u_col)
            if not raw_url or not str(raw_url).strip():
                stats.missing_url_rows += 1
                continue
            label = _parse_label(row.get(l_col))
            if label is None:
                stats.invalid_label_rows += 1
                continue
            norm = _validate_and_normalize_url(str(raw_url), assume_https_for_bare_domain=False)
            if norm is None:
                stats.malformed_rows += 1
                continue
            row_source = str(row.get(s_col)).strip() if s_col and row.get(s_col) else src
            row_date = str(row.get(d_col)).strip() if d_col and row.get(d_col) else stats.collected_at
            records.append(_build_record(norm, label, row_source, row_date))
            stats.accepted_rows += 1

    return records, stats


def build_combined_dataset(
    batches: Sequence[Tuple[List[Dict[str, object]], SourceStats]],
    deduplicate_near: bool = True,
) -> DatasetBuildResult:
    """Combine loaded source batches, resolve duplicates, and build provenance manifest."""
    all_records: List[Dict[str, object]] = []
    source_stats: List[Dict[str, object]] = []
    for records, stats in batches:
        all_records.extend(records)
        source_stats.append(asdict(stats))

    if not all_records:
        raise ValueError("No valid dataset records were loaded from the provided sources.")

    df = pd.DataFrame(all_records)
    raw_total = len(df)

    # Identify conflicting labels for identical normalized URLs (drop them as ambiguous).
    label_counts = df.groupby("url")["label"].nunique()
    conflicting_urls = set(label_counts[label_counts > 1].index)
    conflict_count = int(df["url"].isin(conflicting_urls).sum())
    if conflicting_urls:
        df = df[~df["url"].isin(conflicting_urls)].copy()

    # Exact URL deduplication
    before_exact = len(df)
    df = df.drop_duplicates(subset=["url"], keep="first").reset_index(drop=True)
    exact_duplicates_removed = before_exact - len(df)

    # Optional near-duplicate deduplication (same host + path)
    near_duplicates_removed = 0
    if deduplicate_near:
        before_near = len(df)
        df = df.drop_duplicates(subset=["near_dup_key"], keep="first").reset_index(drop=True)
        near_duplicates_removed = before_near - len(df)

    # Validate final labels strictly
    invalid_mask = ~df["label"].isin(VALID_LABELS)
    if invalid_mask.any():
        raise ValueError(f"Dataset contains {int(invalid_mask.sum())} invalid label rows after validation.")

    df["label"] = df["label"].astype(int)
    class_counts = {str(k): int(v) for k, v in df["label"].value_counts().sort_index().items()}

    manifest: Dict[str, object] = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "label_definitions": {str(k): v for k, v in LABEL_DEFINITIONS.items()},
        "raw_accepted_records": raw_total,
        "conflicting_label_rows_removed": conflict_count,
        "exact_duplicates_removed": exact_duplicates_removed,
        "near_duplicates_removed": near_duplicates_removed,
        "final_records": len(df),
        "unique_registrable_domains": int(df["registrable_domain"].nunique()),
        "class_distribution": class_counts,
        "sources": source_stats,
    }

    return DatasetBuildResult(dataframe=df, manifest=manifest)


def save_dataset_bundle(
    result: DatasetBuildResult,
    output_csv: Path,
    manifest_json: Path,
) -> None:
    """Persist combined dataset CSV and provenance manifest JSON."""
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    manifest_json.parent.mkdir(parents=True, exist_ok=True)
    result.dataframe.to_csv(output_csv, index=False)
    manifest_json.write_text(json.dumps(result.manifest, indent=2), encoding="utf-8")


def discover_and_load_datasets(
    datasets_dir: Path,
    benign_max_rows: Optional[int] = None,
) -> DatasetBuildResult:
    """Auto-discover supported dataset files inside ml/datasets/ and load them."""
    batches: List[Tuple[List[Dict[str, object]], SourceStats]] = []
    d = Path(datasets_dir)
    if not d.exists():
        raise FileNotFoundError(f"Datasets directory does not exist: {d}")

    # Load known source filenames or glob patterns.
    phishtank_files = sorted(d.glob("*phishtank*.csv"))
    for fp in phishtank_files:
        batches.append(load_phishtank_csv(fp))

    openphish_files = sorted(d.glob("*openphish*.txt"))
    for fp in openphish_files:
        batches.append(load_openphish_txt(fp, source_name="openphish", label=1))

    extra_phish_files = sorted(d.glob("*phishing*.txt"))
    for fp in extra_phish_files:
        if fp not in openphish_files:
            batches.append(load_openphish_txt(fp, source_name=fp.stem, label=1))

    benign_patterns = ("*tranco*.csv", "*top*.csv", "*benign*.csv", "*majestic*.csv", "*benign*.txt", "*top*.txt")
    seen_benign = set()
    for pat in benign_patterns:
        for fp in sorted(d.glob(pat)):
            if fp in seen_benign:
                continue
            seen_benign.add(fp)
            batches.append(load_benign_top_sites(fp, max_rows=benign_max_rows, source_name=fp.stem))

    labeled_files = sorted(d.glob("*labeled*.csv"))
    for fp in labeled_files:
        batches.append(load_labeled_csv(fp))

    if not batches:
        raise FileNotFoundError(
            f"No supported dataset files found in {d}. "
            "Add PhishTank (*phishtank*.csv), OpenPhish (*openphish*.txt), "
            "top-sites (*tranco*.csv / *top*.csv / *benign*.txt), or *labeled*.csv."
        )

    return build_combined_dataset(batches)


def _iter_source_names(manifest: Dict[str, object]) -> Iterable[str]:
    for src in manifest.get("sources", []):  # type: ignore[union-attr]
        if isinstance(src, dict) and "source_name" in src:
            yield str(src["source_name"])
