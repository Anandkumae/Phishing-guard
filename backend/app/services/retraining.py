"""Persistent, staged model retraining jobs."""

from __future__ import annotations

import csv
import json
import logging
import os
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

from sqlalchemy import or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database.session import create_session
from app.models.entities import FalsePositiveReport, ModelVersion, RetrainingJob

PROJECT_ROOT = Path(__file__).resolve().parents[3]
_lock = threading.Lock()
_worker_running = False
STALE_WORKER_AFTER = timedelta(seconds=90)
SUPERVISOR_INTERVAL_SECONDS = 20
HEARTBEAT_INTERVAL_SECONDS = 15
logger = logging.getLogger(__name__)


def _iso(value: Optional[datetime]) -> Optional[str]:
    return value.isoformat() if value is not None else None


def serialize_job(job: RetrainingJob) -> dict[str, Any]:
    return {
        "id": job.id,
        "status": job.status,
        "candidate_version": job.candidate_version,
        "message": job.message,
        "log_tail": job.log_tail,
        "created_at": _iso(job.created_at),
        "started_at": _iso(job.started_at),
        "completed_at": _iso(job.completed_at),
        "heartbeat_at": _iso(job.heartbeat_at),
        "requested_by": job.requested_by,
        "reason": job.reason,
    }


def get_retraining_job(database_url: str, job_id: str) -> Optional[dict[str, Any]]:
    db = create_session(database_url)
    try:
        job = db.get(RetrainingJob, job_id)
        return serialize_job(job) if job is not None else None
    finally:
        db.close()


def approved_report_rows(db: Session) -> list[tuple[str, int]]:
    """Return only analyst-accepted reports with an explicit binary correction."""
    records = db.execute(
        select(FalsePositiveReport.url_redacted, FalsePositiveReport.corrected_verdict)
        .where(
            FalsePositiveReport.status == "accepted",
            FalsePositiveReport.corrected_verdict.in_(("legitimate", "phishing")),
        )
        .order_by(FalsePositiveReport.id.asc())
    ).all()
    return [
        (url, 0 if verdict == "legitimate" else 1)
        for url, verdict in records
    ]


def _store_failed_job(database_url: str, job_id: str, message: str, log_tail: str = "") -> None:
    db = create_session(database_url)
    try:
        job = db.get(RetrainingJob, job_id)
        if job is not None and job.status in {"queued", "running"}:
            job.status = "failed"
            job.message = message
            job.log_tail = log_tail[-4000:]
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
    except Exception:
        db.rollback()
        logger.exception("Could not persist failure for retraining job %s", job_id)
    finally:
        db.close()


def start_retraining(job_id: str, database_url: str) -> dict[str, Any]:
    """Start a durable queued job; its active model is never promoted here."""
    global _worker_running
    db = create_session(database_url)
    try:
        job = db.get(RetrainingJob, job_id)
        if job is None:
            raise ValueError("Retraining job not found.")
        if job.status != "queued":
            return serialize_job(job)
    finally:
        db.close()

    with _lock:
        if _worker_running:
            return get_retraining_job(database_url, job_id) or {}
        _worker_running = True

    worker = threading.Thread(
        target=_run_retraining,
        args=(job_id, database_url),
        name=f"phishing-guard-retraining-{job_id}",
        daemon=True,
    )
    try:
        worker.start()
    except RuntimeError as exc:
        with _lock:
            _worker_running = False
        _store_failed_job(database_url, job_id, f"Could not start training worker: {exc}")
        logger.exception("Could not start retraining worker for job %s", job_id)
    return get_retraining_job(database_url, job_id) or {}


def recover_retraining_jobs(database_url: str) -> None:
    """Mark stale workers interrupted and resume any committed queued job."""
    db = create_session(database_url)
    try:
        cutoff = datetime.now(timezone.utc) - STALE_WORKER_AFTER
        interrupted = db.execute(
            select(RetrainingJob).where(
                RetrainingJob.status == "running",
                or_(
                    RetrainingJob.heartbeat_at.is_(None),
                    RetrainingJob.heartbeat_at < cutoff,
                ),
            )
        ).scalars().all()
        for job in interrupted:
            job.status = "failed"
            job.message = "The training worker stopped reporting progress; submit a new job."
            job.completed_at = datetime.now(timezone.utc)
        db.flush()
        queued_ids = db.execute(
            select(RetrainingJob.id)
            .where(RetrainingJob.status == "queued")
            .order_by(RetrainingJob.created_at.asc())
        ).scalars().all()
        running_job = db.execute(
            select(RetrainingJob.id)
            .where(RetrainingJob.status == "running")
            .limit(1)
        ).scalar_one_or_none()
        db.commit()
    finally:
        db.close()

    if running_job is None:
        for job_id in queued_ids:
            start_retraining(job_id, database_url)


def start_retraining_supervisor(database_url: str) -> threading.Event:
    """Recover stale jobs and launch committed queued jobs while the API is alive."""
    stop_event = threading.Event()

    def supervise() -> None:
        while not stop_event.is_set():
            try:
                recover_retraining_jobs(database_url)
            except Exception:
                logger.exception("Retraining job recovery failed; it will retry.")
            stop_event.wait(SUPERVISOR_INTERVAL_SECONDS)

    threading.Thread(
        target=supervise,
        name="phishing-guard-retraining-supervisor",
        daemon=True,
    ).start()
    return stop_event


def _write_approved_reports(database_url: str, path: Path) -> int:
    db = create_session(database_url)
    try:
        rows = approved_report_rows(db)
    finally:
        db.close()
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(("url", "label", "source"))
        for url, label in rows:
            writer.writerow((url, label, "admin_reviewed_report"))
    return len(rows)


def _heartbeat_retraining_job(job_id: str, database_url: str, stop_event: threading.Event) -> None:
    while not stop_event.wait(HEARTBEAT_INTERVAL_SECONDS):
        db = create_session(database_url)
        try:
            now = datetime.now(timezone.utc)
            result = db.execute(
                update(RetrainingJob)
                .where(RetrainingJob.id == job_id, RetrainingJob.status == "running")
                .values(heartbeat_at=now, updated_at=now)
            )
            db.commit()
            if result.rowcount == 0:
                return
        except Exception:
            db.rollback()
            logger.exception("Could not update heartbeat for retraining job %s", job_id)
        finally:
            db.close()


def _run_retraining(job_id: str, database_url: str) -> None:
    global _worker_running
    output = ""
    heartbeat_stop = threading.Event()
    heartbeat_worker: Optional[threading.Thread] = None
    try:
        db = create_session(database_url)
        try:
            now = datetime.now(timezone.utc)
            claimed = db.execute(
                update(RetrainingJob)
                .where(RetrainingJob.id == job_id, RetrainingJob.status == "queued")
                .values(
                    status="running",
                    started_at=now,
                    heartbeat_at=now,
                    message="Training the candidate model from local datasets and analyst-approved labels.",
                    updated_at=now,
                )
            )
            if claimed.rowcount != 1:
                db.rollback()
                return
            try:
                db.commit()
            except IntegrityError:
                db.rollback()
                return
        finally:
            db.close()

        heartbeat_worker = threading.Thread(
            target=_heartbeat_retraining_job,
            args=(job_id, database_url, heartbeat_stop),
            name=f"phishing-guard-retraining-heartbeat-{job_id}",
            daemon=True,
        )
        heartbeat_worker.start()

        with tempfile.TemporaryDirectory(prefix="phishing-guard-reports-") as temp_dir:
            env = os.environ.copy()
            env["PHISHING_GUARD_CANDIDATE_ID"] = job_id
            approved_path = Path(temp_dir) / "approved_reports.csv"
            approved_count = _write_approved_reports(database_url, approved_path)
            if approved_count:
                env["PHISHING_GUARD_APPROVED_REPORTS"] = str(approved_path)
            else:
                env.pop("PHISHING_GUARD_APPROVED_REPORTS", None)
            result = subprocess.run(
                [sys.executable, "-m", "ml.training.retrain_v2"],
                cwd=str(PROJECT_ROOT),
                capture_output=True,
                text=True,
                check=False,
                env=env,
            )
        output = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 0:
            raise RuntimeError(
                f"Training exited with code {result.returncode}. "
                "Check the job log and local training datasets."
            )

        metrics_path = (
            PROJECT_ROOT
            / "ml"
            / "evaluation"
            / f"metrics_candidate_{job_id}.json"
        )
        if not metrics_path.is_file():
            raise RuntimeError("Training completed without producing candidate metrics.")
        metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
        version = str(metrics["model_version"])
        artifact = PROJECT_ROOT / "ml" / "artifacts" / f"model_candidate_{version}.joblib"
        if not artifact.is_file():
            raise RuntimeError("Training completed without producing the candidate artifact.")

        db = create_session(database_url)
        try:
            job = db.get(RetrainingJob, job_id)
            if job is None:
                raise RuntimeError("Retraining job disappeared before candidate registration.")
            if job.status != "running":
                raise RuntimeError("This retraining job was marked interrupted before registration.")
            if db.execute(
                select(ModelVersion.id).where(ModelVersion.version == version)
            ).scalar_one_or_none() is not None:
                raise RuntimeError(f"Model version {version} is already registered.")
            db.add(
                ModelVersion(
                    version=version,
                    model_name=str(metrics["selected_model"]),
                    artifact_path=str(artifact),
                    is_active=False,
                    metrics_json=metrics,
                    threshold_config_json={"threshold": metrics.get("threshold")},
                )
            )
            job.status = "candidate_ready"
            job.candidate_version = version
            job.message = (
                "Candidate is registered for review and has not replaced the active model."
            )
            job.log_tail = output[-4000:]
            job.completed_at = datetime.now(timezone.utc)
            db.commit()
        finally:
            db.close()
    except Exception as exc:
        logger.exception("Retraining job %s failed", job_id)
        _store_failed_job(database_url, job_id, str(exc), output)
    finally:
        heartbeat_stop.set()
        if heartbeat_worker is not None:
            heartbeat_worker.join(timeout=HEARTBEAT_INTERVAL_SECONDS + 1)
        with _lock:
            _worker_running = False
