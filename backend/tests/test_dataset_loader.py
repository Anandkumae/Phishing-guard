"""Unit tests for dataset loader normalization, validation, and deduplication."""

from pathlib import Path

import pytest

from ml.training.dataset_loader import (
    build_combined_dataset,
    load_benign_top_sites,
    load_labeled_csv,
    load_openphish_txt,
    load_phishtank_csv,
)


def test_load_phishtank_csv_handles_malformed_and_missing(tmp_path: Path) -> None:
    fp = tmp_path / "phishtank.csv"
    fp.write_text(
        "phish_id,url,verified,submission_time\n"
        "1,http://bad-login.example.test/verify,yes,2026-12-01T10:00:00+00:00\n"
        "2,,yes,2026-12-01T10:00:00+00:00\n"
        "3,not a valid url with spaces,yes,2026-12-01T10:00:00+00:00\n"
        "4,http://unverified.example.test/login,no,2026-12-02T10:00:00+00:00\n",
        encoding="utf-8",
    )
    records, stats = load_phishtank_csv(fp, verified_only=True)
    assert stats.raw_rows == 4
    assert stats.missing_url_rows == 1
    assert stats.malformed_rows == 1
    assert stats.accepted_rows == 1
    assert records[0]["label"] == 1
    assert records[0]["source"] == "phishtank"
    assert records[0]["collected_at"] == "2026-12-01"


def test_load_openphish_txt_and_deduplication(tmp_path: Path) -> None:
    fp = tmp_path / "openphish.txt"
    fp.write_text(
        "# comment line\n"
        "http://phish-one.example.test/login\n"
        "http://PHISH-ONE.example.test/login#frag\n"
        "http://phish-one.example.test/login/?a=1\n"
        "invalidtoken\n",
        encoding="utf-8",
    )
    records, stats = load_openphish_txt(fp)
    assert stats.raw_rows == 4
    assert stats.malformed_rows == 1
    assert stats.accepted_rows == 3

    built = build_combined_dataset([(records, stats)], deduplicate_near=True)
    assert built.manifest["exact_duplicates_removed"] == 1
    assert built.manifest["near_duplicates_removed"] == 1
    assert built.manifest["final_records"] == 1


def test_load_benign_top_sites_csv_rank_domain(tmp_path: Path) -> None:
    fp = tmp_path / "tranco_sample.csv"
    fp.write_text("1,example.com\n2,example.org\n3,bad domain\n", encoding="utf-8")
    records, stats = load_benign_top_sites(fp)
    assert stats.accepted_rows == 2
    assert stats.malformed_rows == 1
    assert records[0]["url"] == "https://example.com"
    assert records[0]["label"] == 0


def test_load_labeled_csv_rejects_invalid_labels(tmp_path: Path) -> None:
    fp = tmp_path / "labeled.csv"
    fp.write_text(
        "url,label\n"
        "https://example.com,0\n"
        "http://phish.example.test/login,1\n"
        "https://unknown.example.com,2\n"
        "https://missing-label.example.com,\n",
        encoding="utf-8",
    )
    records, stats = load_labeled_csv(fp)
    assert stats.accepted_rows == 2
    assert stats.invalid_label_rows == 2


def test_conflicting_labels_removed_during_merge(tmp_path: Path) -> None:
    phish_fp = tmp_path / "openphish.txt"
    phish_fp.write_text("https://shared.example.com/path\n", encoding="utf-8")
    benign_fp = tmp_path / "benign.csv"
    benign_fp.write_text("url,label\nhttps://shared.example.com/path,0\n", encoding="utf-8")

    b1 = load_openphish_txt(phish_fp)
    b2 = load_labeled_csv(benign_fp)
    result = build_combined_dataset([b1, b2])
    assert result.manifest["conflicting_label_rows_removed"] == 2
    assert result.dataframe.empty


def test_missing_url_column_raises(tmp_path: Path) -> None:
    fp = tmp_path / "bad.csv"
    fp.write_text("foo,bar\n1,2\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_phishtank_csv(fp)
