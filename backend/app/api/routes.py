"""Versioned CloudLog Lens API routes."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from cloudlog_engine.ingestion import IngestionIssue
from cloudlog_engine.ingestion.pipeline import parse_stream
from cloudlog_engine.parsers import (
    ApacheCombinedParser,
    JSONLinesParser,
    NginxCombinedParser,
)
from fastapi import APIRouter, BackgroundTasks, File, HTTPException, Query, Request, UploadFile
from sqlalchemy import func, select

from app.core.config import MAX_UPLOAD_BYTES, UPLOAD_CHUNK_BYTES, UPLOAD_DIR, AppSettings
from app.core.database import build_session_factory, session_scope
from app.main_state import engine
from app.models import AnalysisJob, FindingRecord, LogEvent
from app.services.analysis import persist_and_detect_events
from app.services.repository import (
    create_job,
    list_job_events,
    list_job_findings,
    record_stage_metric,
    transition_job,
)

logger = logging.getLogger(__name__)
router = APIRouter()
SessionFactory = build_session_factory(engine)

PARSERS = {
    "apache": ApacheCombinedParser,
    "nginx": NginxCombinedParser,
    "jsonl": JSONLinesParser,
}


def _timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def _job_dict(job: AnalysisJob) -> dict:
    return {
        "job_id": job.job_id,
        "source_name": job.source_name,
        "status": job.status,
        "created_at": _timestamp(job.created_at),
        "started_at": _timestamp(job.started_at),
        "finished_at": _timestamp(job.finished_at),
        "input_records": job.input_records,
        "parsed_events": job.parsed_events,
        "issue_count": job.issue_count,
        "finding_count": job.finding_count,
        "error_code": job.error_code,
    }


def _event_dict(event: LogEvent) -> dict:
    return {
        "event_id": event.event_id,
        "timestamp": _timestamp(event.timestamp),
        "event_type": event.event_type,
        "severity": event.severity,
        "source_name": event.source_name,
        "source_format": event.source_format,
        "host": event.host,
        "client_ip": event.client_ip,
        "user": event.user,
        "http_method": event.http_method,
        "http_target": event.http_target,
        "http_status": event.http_status,
        "auth_outcome": event.auth_outcome,
    }


def _finding_dict(finding: FindingRecord) -> dict:
    return {
        "finding_id": finding.finding_id,
        "job_id": finding.job_id,
        "rule_id": finding.rule_id,
        "rule_version": finding.rule_version,
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity,
        "subject": finding.subject,
        "window_start": _timestamp(finding.window_start),
        "window_end": _timestamp(finding.window_end),
        "threshold": finding.threshold,
        "observed_value": finding.observed_value,
        "evidence": [
            {
                "event_id": item.event_id,
                "timestamp": _timestamp(item.timestamp),
            }
            for item in finding.evidence
        ],
    }


def _session_factory(request: Request | None = None):
    if request is not None:
        app_factory = getattr(request.app.state, "session_factory", None)
        if app_factory is not None:
            return app_factory
    return SessionFactory


def _process_upload(
    job_id: str,
    path: str,
    parser_name: str,
    *,
    session_factory=None,
) -> None:
    """Process one saved upload outside the HTTP request lifecycle."""
    source_path = Path(path)
    factory = session_factory or SessionFactory
    try:
        parser_type = PARSERS[parser_name]
        parser = parser_type(source_name=source_path.name)
        input_records = 0
        issue_count = 0

        with session_scope(factory) as session:
            transition_job(session, job_id, "running")

            def stream_results():
                nonlocal input_records
                with source_path.open("rb") as stream:
                    for result in parse_stream(stream, parser):
                        input_records += 1
                        yield result

            def record_issue(_issue: IngestionIssue) -> None:
                nonlocal issue_count
                issue_count += 1

            analysis_started = datetime.now(UTC)
            summary = persist_and_detect_events(
                session,
                job_id,
                stream_results(),
                batch_size=500,
                on_issue=record_issue,
            )
            elapsed = (datetime.now(UTC) - analysis_started).total_seconds()

            job = session.get(AnalysisJob, job_id)
            job.input_records = input_records
            job.issue_count = issue_count
            if summary.duplicate_event_ids:
                logger.warning(
                    "Analysis job %s skipped %d duplicate event_id records "
                    "(code=duplicate_event_id)",
                    job_id,
                    summary.duplicate_event_ids,
                )

            record_stage_metric(
                session,
                job_id,
                "parse_and_detect",
                summary.persisted_events,
                elapsed,
            )
            transition_job(session, job_id, "succeeded")

        logger.info("Analysis job %s completed", job_id)
    except Exception:
        logger.exception("Analysis job %s failed", job_id)
        try:
            with session_scope(factory) as session:
                job = session.get(AnalysisJob, job_id)
                if job is not None and job.status in {"queued", "running"}:
                    transition_job(
                        session,
                        job_id,
                        "failed",
                        error_code="analysis_failed",
                    )
        except Exception:
            logger.exception("Could not mark analysis job %s as failed", job_id)
    finally:
        source_path.unlink(missing_ok=True)


@router.get("/health")
def health():
    return {"status": "ok", "service": "cloudlog-lens-api", "version": "0.1.0"}


@router.post("/jobs/upload", status_code=202)
async def upload_log(
    request: Request,
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    format: str = Query(..., pattern="^(apache|nginx|jsonl)$"),
):
    original_name = Path(file.filename or "").name
    if not original_name or original_name in {".", ".."}:
        raise HTTPException(400, "A valid filename is required")

    app_settings: AppSettings | None = getattr(request.app.state, "settings", None)
    upload_dir = app_settings.upload_dir if app_settings else UPLOAD_DIR
    max_upload_bytes = app_settings.max_upload_bytes if app_settings else MAX_UPLOAD_BYTES
    chunk_bytes = app_settings.upload_chunk_bytes if app_settings else UPLOAD_CHUNK_BYTES

    upload_dir.mkdir(parents=True, exist_ok=True)
    destination = upload_dir / f"{datetime.now(UTC).strftime('%Y%m%d%H%M%S%f')}_{original_name}"

    total = 0
    try:
        with destination.open("xb") as output:
            while chunk := await file.read(chunk_bytes):
                total += len(chunk)
                if total > max_upload_bytes:
                    raise HTTPException(413, "Upload exceeds the configured size limit")
                output.write(chunk)
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    finally:
        await file.close()

    if total == 0:
        destination.unlink(missing_ok=True)
        raise HTTPException(400, "The uploaded file is empty")

    session_factory = _session_factory(request)
    try:
        with session_scope(session_factory) as session:
            job = create_job(session, original_name)
            job_id = job.job_id
    except Exception:
        destination.unlink(missing_ok=True)
        raise

    background_tasks.add_task(
        _process_upload,
        job_id,
        str(destination),
        format,
        session_factory=session_factory,
    )
    return {"job_id": job_id, "status": "queued", "filename": original_name}


@router.get("/dashboard/summary")
def dashboard_summary(request: Request):
    with _session_factory(request)() as session:
        total_jobs = session.scalar(select(func.count()).select_from(AnalysisJob)) or 0
        total_events = session.scalar(select(func.count()).select_from(LogEvent)) or 0
        total_findings = session.scalar(select(func.count()).select_from(FindingRecord)) or 0
        completed_jobs = (
            session.scalar(
                select(func.count())
                .select_from(AnalysisJob)
                .where(AnalysisJob.status == "succeeded")
            )
            or 0
        )
        severity_rows = session.execute(
            select(FindingRecord.severity, func.count()).group_by(FindingRecord.severity)
        ).all()
        recent = session.scalars(
            select(AnalysisJob).order_by(AnalysisJob.created_at.desc()).limit(8)
        ).all()
        return {
            "total_jobs": total_jobs,
            "total_events": total_events,
            "total_findings": total_findings,
            "completed_jobs": completed_jobs,
            "severity_breakdown": {severity: count for severity, count in severity_rows},
            "recent_jobs": [_job_dict(job) for job in recent],
        }


@router.get("/jobs")
def get_jobs(request: Request, limit: int = Query(50, ge=1, le=200)):
    with _session_factory(request)() as session:
        jobs = session.scalars(
            select(AnalysisJob).order_by(AnalysisJob.created_at.desc()).limit(limit)
        ).all()
        return {"items": [_job_dict(job) for job in jobs]}


@router.get("/jobs/{job_id}")
def get_job(request: Request, job_id: str):
    try:
        UUID(job_id)
    except ValueError:
        raise HTTPException(400, "Invalid job ID") from None
    with _session_factory(request)() as session:
        job = session.get(AnalysisJob, job_id)
        if job is None:
            raise HTTPException(404, "Analysis job not found")
        return _job_dict(job)


@router.get("/jobs/{job_id}/events")
def get_events(
    request: Request,
    job_id: str,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    with _session_factory(request)() as session:
        if session.get(AnalysisJob, job_id) is None:
            raise HTTPException(404, "Analysis job not found")
        items = list_job_events(session, job_id, limit=limit, offset=offset)
        return {"items": [_event_dict(item) for item in items], "limit": limit, "offset": offset}


@router.get("/jobs/{job_id}/findings")
def get_findings(
    request: Request,
    job_id: str,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
):
    with _session_factory(request)() as session:
        if session.get(AnalysisJob, job_id) is None:
            raise HTTPException(404, "Analysis job not found")
        items = list_job_findings(session, job_id, limit=limit, offset=offset)
        return {"items": [_finding_dict(item) for item in items], "limit": limit, "offset": offset}


@router.get("/findings")
def all_findings(request: Request, limit: int = Query(100, ge=1, le=500)):
    with _session_factory(request)() as session:
        items = session.scalars(
            select(FindingRecord).order_by(FindingRecord.created_at.desc()).limit(limit)
        ).all()
        return {"items": [_finding_dict(item) for item in items]}
