from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from cloudlog_engine.detection import DetectionConfig
from cloudlog_engine.schema.events import (
    AuthenticationInfo,
    AuthOutcome,
    CanonicalEvent,
    HTTPInfo,
    SourceInfo,
)

from app.core.database import build_engine, build_session_factory, session_scope
from app.models import Base
from app.services.analysis import persist_and_detect_events
from app.services.repository import create_job, list_job_events, list_job_findings, transition_job


@pytest.fixture
def session_factory():
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    yield build_session_factory(engine)
    engine.dispose()


def event(index: int) -> CanonicalEvent:
    return CanonicalEvent(
        timestamp=datetime(2026, 11, 25, 10, 0, tzinfo=UTC) + timedelta(seconds=index),
        source=SourceInfo(name="stream", format="test"),
        event_id=f"20000000-0000-4000-8000-{index:012d}",
        event_type="auth.failure",
        client_ip="198.51.100.7",
        auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="service"),
    )


def test_stream_is_persisted_in_batches_and_detected_across_batch_boundaries(session_factory):
    source = (event(index) for index in range(1, 8))
    with session_scope(session_factory) as session:
        job = create_job(session, "stream.log")
        transition_job(session, job.job_id, "running")
        result = persist_and_detect_events(
            session,
            job.job_id,
            source,
            detection_config=DetectionConfig(failed_login_threshold=7),
            batch_size=2,
        )
        assert result.persisted_events == 7
        assert len(result.findings) == 1
        assert result.findings[0].observed_value == 7
        job_id = job.job_id

    with session_factory() as session:
        assert len(list_job_events(session, job_id)) == 7
        findings = list_job_findings(session, job_id)
        assert len(findings) == 1
        assert findings[0].rule_id == "auth.repeated_failures"


def test_streaming_service_rejects_invalid_batch_size(session_factory):
    with session_scope(session_factory) as session:
        job = create_job(session, "stream.log")
        transition_job(session, job.job_id, "running")
        with pytest.raises(ValueError):
            persist_and_detect_events(session, job.job_id, [], batch_size=0)


def test_persist_and_detect_events_handles_same_timestamp_probe_events_without_collision(
    session_factory,
):
    timestamp = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    source = [
        CanonicalEvent(
            timestamp=timestamp,
            source=SourceInfo(name="stream", format="test"),
            event_id=f"20000000-0000-4000-8000-{i:012d}",
            event_type="http.access",
            client_ip="198.51.100.7",
            http=HTTPInfo(method="GET", target="/.env", status_code=200),
        )
        for i in range(1, 4)
    ]
    with session_scope(session_factory) as session:
        job = create_job(session, "probe.log")
        transition_job(session, job.job_id, "running")
        result = persist_and_detect_events(
            session,
            job.job_id,
            source,
            detection_config=DetectionConfig(),
            batch_size=2,
        )
        assert result.persisted_events == 3
        assert len(result.findings) == 3
        assert len({f.finding_id for f in result.findings}) == 3
        job_id = job.job_id

    with session_factory() as session:
        findings = list_job_findings(session, job_id)
        assert len(findings) == 3
        assert len({f.finding_id for f in findings}) == 3
        assert all(f.rule_id == "web.environment-file-probe" for f in findings)


def test_duplicate_event_ids_in_stream_are_skipped_without_inflating_detections(session_factory):
    timestamp = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    dup_id = "20000000-0000-4000-8000-000000000099"
    first = CanonicalEvent(
        timestamp=timestamp,
        source=SourceInfo(name="dup.jsonl", format="jsonl"),
        event_id=dup_id,
        event_type="auth.failure",
        client_ip="198.51.100.7",
        user="first_user",
        auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="first_user"),
    )
    second_different_payload = CanonicalEvent(
        timestamp=timestamp + timedelta(seconds=1),
        source=SourceInfo(name="dup.jsonl", format="jsonl"),
        event_id=dup_id,
        event_type="auth.failure",
        client_ip="198.51.100.7",
        user="second_user",
        auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="second_user"),
    )
    with session_scope(session_factory) as session:
        job = create_job(session, "dup.jsonl")
        transition_job(session, job.job_id, "running")
        result = persist_and_detect_events(
            session,
            job.job_id,
            [first, second_different_payload],
            detection_config=DetectionConfig(failed_login_threshold=2),
            batch_size=2,
        )
        assert result.persisted_events == 1
        assert result.duplicate_event_ids == 1
        assert result.findings == ()
        job_id = job.job_id

    with session_factory() as session:
        stored = list_job_events(session, job_id)
        assert len(stored) == 1
        assert stored[0].user == "first_user"


def test_reuploading_same_jsonl_with_duplicates_succeeds_across_two_jobs(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from app.api import routes as api_routes
    from app.core.database import build_engine, build_session_factory
    from app.models import Base

    db_path = tmp_path / "upload_test.sqlite"
    upload_dir = tmp_path / "uploads"
    test_engine = build_engine(f"sqlite:///{db_path.as_posix()}")
    Base.metadata.create_all(test_engine)
    test_factory = build_session_factory(test_engine)

    monkeypatch.setattr(api_routes, "SessionFactory", test_factory)
    monkeypatch.setattr(api_routes, "UPLOAD_DIR", upload_dir)

    jsonl_payload = (
        b'{"timestamp":"2026-11-25T10:00:00Z","event_id":"aaaaaaaa-0000-4000-8000-000000000001",'
        b'"event_type":"http.request","client_ip":"192.0.2.50","http":{"method":"GET","target":"/.env","status_code":404}}\n'
        b'{"timestamp":"2026-11-25T10:00:01Z","event_id":"aaaaaaaa-0000-4000-8000-000000000001",'
        b'"event_type":"http.request","client_ip":"192.0.2.50","http":{"method":"GET","target":"/.env","status_code":200}}\n'
    )

    try:
        from app.main import app

        client = TestClient(app, raise_server_exceptions=True)
        # Bypass lifespan DB migration since test_engine already initialized schema.
        resp1 = client.post(
            "/api/v1/jobs/upload?format=jsonl",
            files={"file": ("probe.jsonl", jsonl_payload, "application/x-ndjson")},
        )
        assert resp1.status_code == 202
        job1_id = resp1.json()["job_id"]

        resp2 = client.post(
            "/api/v1/jobs/upload?format=jsonl",
            files={"file": ("probe.jsonl", jsonl_payload, "application/x-ndjson")},
        )
        assert resp2.status_code == 202
        job2_id = resp2.json()["job_id"]

        job1 = client.get(f"/api/v1/jobs/{job1_id}").json()
        job2 = client.get(f"/api/v1/jobs/{job2_id}").json()
        assert job1["status"] == "succeeded"
        assert job2["status"] == "succeeded"
        assert job1["input_records"] == 2
        assert job1["parsed_events"] == 1
        assert job1["issue_count"] == 1
        assert job1["finding_count"] == 1
        assert job2["parsed_events"] == 1
        assert job2["issue_count"] == 1
        assert job2["finding_count"] == 1

        summary = client.get("/api/v1/dashboard/summary").json()
        assert summary["total_jobs"] == 2
        assert summary["completed_jobs"] == 2
        assert summary["total_events"] == 2
        assert summary["total_findings"] == 2
    finally:
        test_engine.dispose()


def test_duplicate_event_ids_emit_structured_ingestion_issue_with_source_coordinates(
    session_factory,
):
    from io import BytesIO

    from cloudlog_engine.ingestion import IngestionIssue, IngestionIssueCode, parse_stream
    from cloudlog_engine.parsers import JSONLinesParser

    raw_jsonl = (
        b'{"timestamp":"2026-11-25T10:00:00Z","event_id":"aaaaaaaa-0000-4000-8000-000000000010",'
        b'"event_type":"auth.failure","user":"first","auth":{"outcome":"failure","account":"first"}}\n'
        b'{"timestamp":"2026-11-25T10:00:01Z","event_id":"aaaaaaaa-0000-4000-8000-000000000010",'
        b'"event_type":"auth.failure","user":"second","auth":{"outcome":"failure","account":"second"}}\n'
        b"not-valid-json\n"
    )
    second_line_offset = raw_jsonl.index(b"\n") + 1
    third_line_offset = raw_jsonl.index(b"not-valid-json")

    issues: list[IngestionIssue] = []
    parser = JSONLinesParser(source_name="dup-coords.jsonl")
    with session_scope(session_factory) as session:
        job = create_job(session, "dup-coords.jsonl")
        transition_job(session, job.job_id, "running")
        summary = persist_and_detect_events(
            session,
            job.job_id,
            parse_stream(BytesIO(raw_jsonl), parser),
            detection_config=DetectionConfig(failed_login_threshold=2),
            on_issue=issues.append,
        )
        job_id = job.job_id

    assert summary.persisted_events == 1
    assert summary.duplicate_event_ids == 1
    assert summary.findings == ()
    assert len(issues) == 2
    assert issues[0].code == IngestionIssueCode.DUPLICATE_EVENT_ID
    assert issues[0].line_number == 2
    assert issues[0].byte_offset == second_line_offset
    assert issues[1].code == IngestionIssueCode.INVALID_JSON
    assert issues[1].line_number == 3
    assert issues[1].byte_offset == third_line_offset

    with session_factory() as session:
        stored = list_job_events(session, job_id)
        assert len(stored) == 1
        assert stored[0].user == "first"


def test_direct_canonical_event_duplicates_do_not_fabricate_source_coordinates(session_factory):
    from cloudlog_engine.ingestion import IngestionIssue, IngestionIssueCode

    timestamp = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    dup_id = "aaaaaaaa-0000-4000-8000-000000000020"
    first = CanonicalEvent(
        timestamp=timestamp,
        source=SourceInfo(name="direct", format="test"),
        event_id=dup_id,
        event_type="auth.failure",
        client_ip="198.51.100.7",
        user="first",
        auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="first"),
    )
    second = CanonicalEvent(
        timestamp=timestamp + timedelta(seconds=1),
        source=SourceInfo(name="direct", format="test"),
        event_id=dup_id,
        event_type="auth.failure",
        client_ip="198.51.100.7",
        user="second",
        auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="second"),
    )

    issues: list[IngestionIssue] = []
    with session_scope(session_factory) as session:
        job = create_job(session, "direct.log")
        transition_job(session, job.job_id, "running")
        summary = persist_and_detect_events(
            session,
            job.job_id,
            [first, second],
            detection_config=DetectionConfig(failed_login_threshold=2),
            on_issue=issues.append,
        )
        job_id = job.job_id

    assert summary.persisted_events == 1
    assert summary.duplicate_event_ids == 1
    assert summary.findings == ()
    assert len(issues) == 1
    assert issues[0].code == IngestionIssueCode.DUPLICATE_EVENT_ID
    assert issues[0].line_number is None
    assert issues[0].byte_offset is None

    with session_factory() as session:
        stored = list_job_events(session, job_id)
        assert len(stored) == 1
        assert stored[0].user == "first"
