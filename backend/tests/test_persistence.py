from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from cloudlog_engine.detection import DetectionConfig, run_detections
from cloudlog_engine.schema.events import (
    AuthenticationInfo,
    AuthOutcome,
    CanonicalEvent,
    HTTPInfo,
    SourceInfo,
)
from sqlalchemy import select

from app.core.database import build_engine, build_session_factory, session_scope
from app.models import Base, FindingEvidenceRecord
from app.services.repository import (
    InvalidJobTransition,
    MissingEvidenceEvent,
    create_job,
    list_job_events,
    list_job_findings,
    persist_events,
    persist_findings,
    record_stage_metric,
    transition_job,
)


@pytest.fixture
def session_factory():
    engine = build_engine("sqlite+pysqlite:///:memory:")
    Base.metadata.create_all(engine)
    yield build_session_factory(engine)
    engine.dispose()


def make_event(index: int, *, seconds: int = 0) -> CanonicalEvent:
    timestamp = datetime(2026, 11, 25, 10, 0, tzinfo=UTC) + timedelta(seconds=seconds)
    return CanonicalEvent(
        timestamp=timestamp,
        source=SourceInfo(name="synthetic", format="test"),
        event_id=f"10000000-0000-4000-8000-{index:012d}",
        event_type="auth.failure",
        client_ip="192.0.2.20",
        auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="analyst"),
        attributes={"password": "should-not-persist", "request": {"token": "secret"}},
    )


def test_job_event_finding_lifecycle_and_redaction(session_factory):
    events = [make_event(i, seconds=i * 10) for i in range(1, 4)]
    with session_scope(session_factory) as session:
        job = create_job(session, "synthetic-auth.log")
        transition_job(session, job.job_id, "running")
        count = persist_events(session, job.job_id, iter(events), batch_size=2)
        findings = run_detections(events, DetectionConfig(failed_login_threshold=3))
        assert count == 3
        assert persist_findings(session, job.job_id, findings) == 1
        record_stage_metric(session, job.job_id, "map", 3, 0.025, 0)
        transition_job(session, job.job_id, "succeeded")
        job_id = job.job_id

    with session_factory() as session:
        stored_events = list_job_events(session, job_id)
        stored_findings = list_job_findings(session, job_id)
        assert len(stored_events) == 3
        assert stored_events[0].payload["attributes"]["password"] == "[REDACTED]"
        assert stored_events[0].payload["attributes"]["request"]["token"] == "[REDACTED]"
        assert len(stored_findings) == 1
        assert stored_findings[0].rule_id == "auth.repeated_failures"
        assert len(stored_findings[0].evidence) == 3


def test_finding_cannot_reference_another_jobs_event(session_factory):
    event = make_event(1)
    (finding,) = run_detections([event], DetectionConfig(failed_login_threshold=1))
    with session_scope(session_factory) as session:
        first = create_job(session, "first.log")
        transition_job(session, first.job_id, "running")
        persist_events(session, first.job_id, [event])
        second = create_job(session, "second.log")
        transition_job(session, second.job_id, "running")
        with pytest.raises(MissingEvidenceEvent):
            persist_findings(session, second.job_id, (finding,))


def test_job_state_machine_rejects_terminal_transition(session_factory):
    with session_scope(session_factory) as session:
        job = create_job(session, "sample.log")
        transition_job(session, job.job_id, "cancelled")
        with pytest.raises(InvalidJobTransition):
            transition_job(session, job.job_id, "running")


def test_event_persistence_requires_running_job(session_factory):
    with session_scope(session_factory) as session:
        job = create_job(session, "sample.log")
        with pytest.raises(InvalidJobTransition):
            persist_events(session, job.job_id, [make_event(1)])


def test_pagination_is_bounded(session_factory):
    with session_scope(session_factory) as session:
        job = create_job(session, "sample.log")
        transition_job(session, job.job_id, "running")
        persist_events(session, job.job_id, [make_event(i) for i in range(1, 4)])
        with pytest.raises(ValueError):
            list_job_events(session, job.job_id, limit=501)


def test_evidence_foreign_key_is_persisted(session_factory):
    event = make_event(1)
    (finding,) = run_detections([event], DetectionConfig(failed_login_threshold=1))
    with session_scope(session_factory) as session:
        job = create_job(session, "sample.log")
        transition_job(session, job.job_id, "running")
        persist_events(session, job.job_id, [event])
        persist_findings(session, job.job_id, (finding,))
        evidence = session.scalars(select(FindingEvidenceRecord)).all()
        assert evidence[0].event_id == event.event_id


def test_persist_findings_identical_metadata_distinct_evidence_in_same_job(session_factory):
    timestamp = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    ev1 = CanonicalEvent(
        timestamp=timestamp,
        source=SourceInfo(name="synthetic", format="test"),
        event_id="30000000-0000-4000-8000-000000000001",
        event_type="http.access",
        client_ip="192.0.2.10",
        http=HTTPInfo(method="GET", target="/.env", status_code=200),
    )
    ev2 = CanonicalEvent(
        timestamp=timestamp,
        source=SourceInfo(name="synthetic", format="test"),
        event_id="30000000-0000-4000-8000-000000000002",
        event_type="http.access",
        client_ip="192.0.2.10",
        http=HTTPInfo(method="GET", target="/.env", status_code=200),
    )
    findings = run_detections([ev1, ev2])
    assert len(findings) == 2
    assert findings[0].rule_id == "web.environment-file-probe"
    assert findings[1].rule_id == "web.environment-file-probe"
    assert findings[0].subject == findings[1].subject
    assert findings[0].window_start == findings[1].window_start
    assert findings[0].finding_id != findings[1].finding_id

    with session_scope(session_factory) as session:
        job = create_job(session, "suspicious.log")
        transition_job(session, job.job_id, "running")
        persist_events(session, job.job_id, [ev1, ev2])
        persisted_count = persist_findings(session, job.job_id, findings)
        assert persisted_count == 2
        assert job.finding_count == 2
        job_id = job.job_id

    with session_factory() as session:
        stored_findings = list_job_findings(session, job_id)
        assert len(stored_findings) == 2
        assert stored_findings[0].finding_id != stored_findings[1].finding_id
        assert {f.finding_id for f in stored_findings} == {f.finding_id for f in findings}
        evidence_records = session.scalars(select(FindingEvidenceRecord)).all()
        assert len(evidence_records) == 2
        assert {e.event_id for e in evidence_records} == {ev1.event_id, ev2.event_id}


def test_repeated_analysis_jobs_do_not_collide_on_finding_ids(session_factory):
    timestamp = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    ev_job1 = CanonicalEvent(
        timestamp=timestamp,
        source=SourceInfo(name="synthetic", format="test"),
        event_id="40000000-0000-4000-8000-000000000001",
        event_type="http.access",
        client_ip="192.0.2.10",
        http=HTTPInfo(method="GET", target="/.env", status_code=200),
    )
    ev_job2 = CanonicalEvent(
        timestamp=timestamp,
        source=SourceInfo(name="synthetic", format="test"),
        event_id="40000000-0000-4000-8000-000000000002",
        event_type="http.access",
        client_ip="192.0.2.10",
        http=HTTPInfo(method="GET", target="/.env", status_code=200),
    )
    findings_1 = run_detections([ev_job1])
    findings_2 = run_detections([ev_job2])
    assert len(findings_1) == 1
    assert len(findings_2) == 1
    assert findings_1[0].finding_id != findings_2[0].finding_id

    with session_scope(session_factory) as session:
        job1 = create_job(session, "run1.log")
        transition_job(session, job1.job_id, "running")
        persist_events(session, job1.job_id, [ev_job1])
        assert persist_findings(session, job1.job_id, findings_1) == 1
        assert job1.finding_count == 1
        job1_id = job1.job_id

    with session_scope(session_factory) as session:
        job2 = create_job(session, "run2.log")
        transition_job(session, job2.job_id, "running")
        persist_events(session, job2.job_id, [ev_job2])
        assert persist_findings(session, job2.job_id, findings_2) == 1
        assert job2.finding_count == 1
        job2_id = job2.job_id

    with session_factory() as session:
        job1_findings = list_job_findings(session, job1_id)
        job2_findings = list_job_findings(session, job2_id)
        assert len(job1_findings) == 1
        assert len(job2_findings) == 1
        assert job1_findings[0].finding_id == findings_1[0].finding_id
        assert job2_findings[0].finding_id == findings_2[0].finding_id
        assert job1_findings[0].evidence[0].event_id == ev_job1.event_id
        assert job2_findings[0].evidence[0].event_id == ev_job2.event_id


def test_two_jobs_can_persist_identical_event_and_finding_ids_and_delete_independently(
    session_factory,
):
    from app.models import AnalysisJob, FindingRecord, LogEvent

    timestamp = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)
    shared_event_id = "50000000-0000-4000-8000-000000000001"
    ev_job1 = CanonicalEvent(
        timestamp=timestamp,
        source=SourceInfo(name="job1.jsonl", format="jsonl"),
        event_id=shared_event_id,
        event_type="http.access",
        client_ip="192.0.2.10",
        http=HTTPInfo(method="GET", target="/.env", status_code=200),
    )
    ev_job2 = CanonicalEvent(
        timestamp=timestamp,
        source=SourceInfo(name="job2.jsonl", format="jsonl"),
        event_id=shared_event_id,
        event_type="http.access",
        client_ip="192.0.2.10",
        http=HTTPInfo(method="GET", target="/.env", status_code=200),
    )
    findings_1 = run_detections([ev_job1])
    findings_2 = run_detections([ev_job2])
    assert findings_1[0].finding_id == findings_2[0].finding_id

    with session_scope(session_factory) as session:
        job1 = create_job(session, "job1.jsonl")
        transition_job(session, job1.job_id, "running")
        persist_events(session, job1.job_id, [ev_job1])
        persist_findings(session, job1.job_id, findings_1)
        transition_job(session, job1.job_id, "succeeded")
        job1_id = job1.job_id

        job2 = create_job(session, "job2.jsonl")
        transition_job(session, job2.job_id, "running")
        persist_events(session, job2.job_id, [ev_job2])
        persist_findings(session, job2.job_id, findings_2)
        transition_job(session, job2.job_id, "succeeded")
        job2_id = job2.job_id

    with session_factory() as session:
        j1_events = list_job_events(session, job1_id)
        j2_events = list_job_events(session, job2_id)
        j1_findings = list_job_findings(session, job1_id)
        j2_findings = list_job_findings(session, job2_id)
        assert len(j1_events) == 1 and j1_events[0].event_id == shared_event_id
        assert len(j2_events) == 1 and j2_events[0].event_id == shared_event_id
        assert j1_events[0].source_name == "job1.jsonl"
        assert j2_events[0].source_name == "job2.jsonl"
        assert len(j1_findings) == 1 and j1_findings[0].evidence[0].job_id == job1_id
        assert len(j2_findings) == 1 and j2_findings[0].evidence[0].job_id == job2_id

    # Deleting job1 must cascade its rows without affecting job2's identical IDs.
    with session_scope(session_factory) as session:
        job1_row = session.get(AnalysisJob, job1_id)
        assert job1_row is not None
        session.delete(job1_row)

    with session_factory() as session:
        assert session.scalars(select(LogEvent).where(LogEvent.job_id == job1_id)).all() == []
        assert (
            session.scalars(select(FindingRecord).where(FindingRecord.job_id == job1_id)).all()
            == []
        )
        assert len(list_job_events(session, job2_id)) == 1
        assert len(list_job_findings(session, job2_id)) == 1
