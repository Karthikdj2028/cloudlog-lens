"""Incremental analysis orchestration over the standalone engine."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass

from cloudlog_engine.detection import DetectionAccumulator, DetectionConfig, Finding
from cloudlog_engine.ingestion import IngestionIssue, IngestionIssueCode, ParseResult
from cloudlog_engine.schema.events import CanonicalEvent
from sqlalchemy.orm import Session

from .repository import persist_events, persist_findings


@dataclass(frozen=True, slots=True)
class AnalysisSummary:
    persisted_events: int
    findings: tuple[Finding, ...]
    duplicate_event_ids: int = 0


def persist_and_detect_events(
    session: Session,
    job_id: str,
    events: Iterable[CanonicalEvent | ParseResult],
    *,
    detection_config: DetectionConfig | None = None,
    batch_size: int = 500,
    on_issue: Callable[[IngestionIssue], None] | None = None,
) -> AnalysisSummary:
    """Persist and detect a one-pass stream using bounded event batches.

    The caller owns the surrounding transaction. Detection aggregation retains
    bounded group state and bounded evidence; this function never materializes
    the complete event stream or an unbounded issue list.
    """
    if isinstance(batch_size, bool) or not 1 <= batch_size <= 5000:
        raise ValueError("batch_size must be between 1 and 5000")

    detector = DetectionAccumulator(detection_config)
    seen_event_ids: set[str] = set()
    batch: list[CanonicalEvent] = []
    persisted = 0
    duplicate_event_ids = 0
    for item in events:
        if isinstance(item, ParseResult):
            if item.issue is not None:
                if on_issue is not None:
                    on_issue(item.issue)
                continue
            if item.event is None:
                continue
            event = item.event
            line_number = item.line_number
            byte_offset = item.byte_offset
        elif isinstance(item, CanonicalEvent):
            event = item
            line_number = None
            byte_offset = None
        else:
            raise TypeError("events must contain CanonicalEvent or ParseResult instances")

        if event.event_id in seen_event_ids:
            duplicate_event_ids += 1
            if on_issue is not None:
                on_issue(
                    IngestionIssue(
                        code=IngestionIssueCode.DUPLICATE_EVENT_ID,
                        message="Duplicate event_id skipped within job",
                        line_number=line_number,
                        byte_offset=byte_offset,
                    )
                )
            continue
        seen_event_ids.add(event.event_id)
        detector.add(event)
        batch.append(event)
        if len(batch) >= batch_size:
            persisted += persist_events(session, job_id, batch, batch_size=batch_size)
            batch.clear()

    if batch:
        persisted += persist_events(session, job_id, batch, batch_size=batch_size)

    findings = detector.finish()
    persist_findings(session, job_id, findings)
    return AnalysisSummary(
        persisted_events=persisted,
        findings=findings,
        duplicate_event_ids=duplicate_event_ids,
    )
