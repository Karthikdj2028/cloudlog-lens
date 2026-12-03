from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from cloudlog_engine.detection import (
    DetectionAccumulator,
    DetectionConfig,
    DetectionEvidence,
    Finding,
    FindingSeverity,
    run_detections,
)
from cloudlog_engine.schema.events import (
    AuthenticationInfo,
    AuthOutcome,
    CanonicalEvent,
    HTTPInfo,
    SourceInfo,
)

BASE = datetime(2026, 11, 25, 10, 0, tzinfo=UTC)


def make_event(
    index: int,
    *,
    seconds: int = 0,
    event_type: str = "http.access",
    ip: str = "192.0.2.10",
    status: int | None = 200,
    target: str = "/index.html",
    auth: AuthenticationInfo | None = None,
) -> CanonicalEvent:
    timestamp = BASE + timedelta(seconds=seconds)
    return CanonicalEvent(
        timestamp=timestamp,
        source=SourceInfo(name="synthetic", format="test"),
        event_id=f"00000000-0000-4000-8000-{index:012d}",
        event_type=event_type,
        client_ip=ip,
        auth=auth,
        http=(
            HTTPInfo(method="GET", target=target, status_code=status)
            if event_type.startswith("http")
            else None
        ),
    )


def test_repeated_login_failures_include_threshold_and_bounded_evidence():
    events = [
        make_event(
            index,
            seconds=index * 30,
            event_type="auth.failure",
            status=None,
            auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="alice"),
        )
        for index in range(1, 4)
    ]
    findings = run_detections(
        events,
        DetectionConfig(failed_login_threshold=3, max_evidence_per_finding=2),
    )
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "auth.repeated_failures"
    assert finding.severity == FindingSeverity.HIGH
    assert finding.threshold == 3
    assert finding.observed_value == 3
    assert len(finding.evidence) == 2


def test_login_failures_in_separate_tumbling_windows_do_not_combine():
    events = [
        make_event(
            1,
            seconds=1,
            event_type="auth.failure",
            status=None,
            auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="alice"),
        ),
        make_event(
            2,
            seconds=301,
            event_type="auth.failure",
            status=None,
            auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="alice"),
        ),
    ]
    assert not run_detections(events, DetectionConfig(failed_login_threshold=2))


def test_server_error_burst_and_high_request_rate_are_distinct_rules():
    events = [make_event(i, seconds=i, status=500) for i in range(1, 4)]
    findings = run_detections(
        events,
        DetectionConfig(server_error_threshold=3, request_rate_threshold=3),
    )
    assert {item.rule_id for item in findings} == {
        "http.server_error_burst",
        "traffic.high_request_rate",
    }


def test_request_rate_counts_http_requests_even_without_status_code():
    events = [make_event(i, status=None) for i in range(1, 3)]
    findings = run_detections(events, DetectionConfig(request_rate_threshold=2))
    assert [item.rule_id for item in findings] == ["traffic.high_request_rate"]


@pytest.mark.parametrize(
    ("target", "rule_id"),
    [
        ("/../../etc/passwd", "web.path-traversal"),
        ("/.env", "web.environment-file-probe"),
        ("/search?q=UNION%20SELECT%20password", "web.sql-injection-probe"),
        ("/<script>alert(1)</script>", "web.script-injection-probe"),
    ],
)
def test_suspicious_url_indicators(target: str, rule_id: str):
    (finding,) = run_detections([make_event(1, target=target)])
    assert finding.rule_id == rule_id
    assert finding.evidence[0].event_id == "00000000-0000-4000-8000-000000000001"


def test_detection_ids_and_order_are_deterministic():
    events = [make_event(i, seconds=i) for i in range(1, 4)]
    config = DetectionConfig(server_error_threshold=2, request_rate_threshold=2)
    first = run_detections(events, config)
    second = run_detections(events, config)
    assert first == second


def test_detection_group_limit_is_enforced():
    events = [make_event(i, ip=f"192.0.2.{i}") for i in range(1, 4)]
    with pytest.raises(ValueError, match="group limit"):
        run_detections(events, DetectionConfig(max_groups=2))


def test_suspicious_url_same_ip_and_timestamp_different_event_ids_produce_distinct_finding_ids():
    event1 = make_event(1, seconds=0, target="/.env")
    event2 = make_event(2, seconds=0, target="/.env")
    findings = run_detections([event1, event2])
    assert len(findings) == 2
    assert findings[0].rule_id == "web.environment-file-probe"
    assert findings[1].rule_id == "web.environment-file-probe"
    assert findings[0].subject == findings[1].subject
    assert findings[0].window_start == findings[1].window_start
    assert findings[0].finding_id != findings[1].finding_id


def test_reprocessing_same_canonical_events_produces_identical_finding_ids():
    events = [
        make_event(1, seconds=0, target="/.env"),
        make_event(
            2,
            seconds=10,
            event_type="auth.failure",
            auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="analyst"),
        ),
        make_event(
            3,
            seconds=20,
            event_type="auth.failure",
            auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="analyst"),
        ),
    ]
    config = DetectionConfig(failed_login_threshold=2)
    run_1 = run_detections(events, config)
    run_2 = run_detections(events, config)
    assert len(run_1) >= 2
    assert [f.finding_id for f in run_1] == [f.finding_id for f in run_2]


def test_evidence_reordering_does_not_change_generated_finding_id():
    ev1 = DetectionEvidence("00000000-0000-4000-8000-000000000001", BASE)
    ev2 = DetectionEvidence("00000000-0000-4000-8000-000000000002", BASE + timedelta(seconds=1))
    finding_a = Finding.build(
        rule_id="test.rule",
        rule_version="1.0.0",
        title="Test",
        description="Test description",
        severity=FindingSeverity.LOW,
        subject="ip=192.0.2.10",
        window_start=BASE,
        window_end=BASE + timedelta(seconds=60),
        threshold=2,
        observed_value=2,
        evidence=(ev1, ev2),
    )
    finding_b = Finding.build(
        rule_id="test.rule",
        rule_version="1.0.0",
        title="Test",
        description="Test description",
        severity=FindingSeverity.LOW,
        subject="ip=192.0.2.10",
        window_start=BASE,
        window_end=BASE + timedelta(seconds=60),
        threshold=2,
        observed_value=2,
        evidence=(ev2, ev1),
    )
    assert finding_a.finding_id == finding_b.finding_id


def test_aggregate_detections_remain_deterministic():
    events = [
        make_event(i, seconds=i * 5, status=500, event_type="http.access") for i in range(1, 6)
    ] + [
        make_event(
            10 + i,
            seconds=i * 5,
            event_type="auth.failure",
            auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="user1"),
        )
        for i in range(1, 4)
    ]
    config = DetectionConfig(
        server_error_threshold=3,
        request_rate_threshold=3,
        failed_login_threshold=3,
    )
    first_run = run_detections(events, config)
    second_run = run_detections(events, config)
    assert len(first_run) == 3
    assert {f.rule_id for f in first_run} == {
        "auth.repeated_failures",
        "http.server_error_burst",
        "traffic.high_request_rate",
    }
    assert first_run == second_run


def test_duplicate_evidence_event_is_not_duplicated_in_finding():
    ev = DetectionEvidence("00000000-0000-4000-8000-000000000001", BASE)
    finding = Finding.build(
        rule_id="test.rule",
        rule_version="1.0.0",
        title="Test",
        description="Test description",
        severity=FindingSeverity.LOW,
        subject="ip=192.0.2.10",
        window_start=BASE,
        window_end=BASE + timedelta(seconds=60),
        threshold=1,
        observed_value=1,
        evidence=(ev, ev),
    )
    assert len(finding.evidence) == 1
    assert finding.evidence[0] == ev

    with pytest.raises(ValueError, match="duplicate evidence"):
        Finding(
            finding_id="00000000-0000-4000-8000-000000000099",
            rule_id="test.rule",
            rule_version="1.0.0",
            title="Test",
            description="Test description",
            severity=FindingSeverity.LOW,
            subject="ip=192.0.2.10",
            window_start=BASE,
            window_end=BASE + timedelta(seconds=60),
            threshold=1,
            observed_value=1,
            evidence=(ev, ev),
        )

    event = make_event(1, seconds=0, status=500)
    accumulator = DetectionAccumulator(
        DetectionConfig(server_error_threshold=1, max_evidence_per_finding=5)
    )
    accumulator.add(event)
    accumulator._add("http.server_error_burst", "ip=192.0.2.10", BASE, event)
    (f,) = [f for f in accumulator.finish() if f.rule_id == "http.server_error_burst"]
    assert len(f.evidence) == 1


@pytest.mark.parametrize(
    "event_factory",
    [
        lambda: make_event(
            1,
            event_type="auth.failure",
            status=None,
            auth=AuthenticationInfo(outcome=AuthOutcome.FAILURE, account="alice"),
        ),
        lambda: make_event(1, status=500),
        lambda: make_event(1, status=200),
        lambda: make_event(1, target="/.env"),
    ],
)
def test_accumulator_rejects_duplicate_event_id_across_all_rules(event_factory):
    detector = DetectionAccumulator(
        DetectionConfig(
            failed_login_threshold=1,
            server_error_threshold=1,
            request_rate_threshold=1,
        )
    )
    detector.add(event_factory())
    with pytest.raises(ValueError, match="duplicate event_id"):
        detector.add(event_factory())
    with pytest.raises(ValueError, match="duplicate event_id"):
        run_detections([event_factory(), event_factory()])
