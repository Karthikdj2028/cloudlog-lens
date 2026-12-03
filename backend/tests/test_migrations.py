from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text


def test_initial_migration_creates_all_persistence_tables(tmp_path, monkeypatch):
    monkeypatch.delenv("CLOUDLOG_DATABASE_URL", raising=False)
    database_path = tmp_path / "migration-test.sqlite"

    alembic_ini = Path(__file__).resolve().parents[1] / "alembic.ini"
    config = Config(str(alembic_ini))
    config.set_main_option("sqlalchemy.url", f"sqlite:///{database_path.as_posix()}")

    command.upgrade(config, "head")

    engine = create_engine(f"sqlite:///{database_path.as_posix()}")
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()

    assert {
        "alembic_version",
        "analysis_jobs",
        "log_events",
        "findings",
        "finding_evidence",
        "job_stage_metrics",
    } <= tables


def test_upgrade_from_0001_preserves_data_backfills_evidence_and_allows_cross_job_duplicates(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("CLOUDLOG_DATABASE_URL", raising=False)
    database_path = tmp_path / "migration-upgrade-test.sqlite"
    db_url = f"sqlite:///{database_path.as_posix()}"

    alembic_ini = Path(__file__).resolve().parents[1] / "alembic.ini"
    config = Config(str(alembic_ini))
    config.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(config, "0001_initial")

    now = datetime(2026, 11, 25, 10, 0, tzinfo=UTC).isoformat()
    job1_id = "11111111-1111-4111-8111-111111111111"
    job2_id = "22222222-2222-4222-8222-222222222222"
    event_id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    finding_id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

    engine = create_engine(db_url)
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO analysis_jobs "
                    "(job_id, source_name, status, created_at, input_records, parsed_events, "
                    "issue_count, finding_count, engine_version) "
                    "VALUES (:job_id, 'legacy.jsonl', 'succeeded', :now, 1, 1, 0, 1, '0.1.0')"
                ),
                {"job_id": job1_id, "now": now},
            )
            conn.execute(
                text(
                    "INSERT INTO log_events "
                    "(event_id, job_id, timestamp, observed_at, event_type, severity, "
                    "source_name, source_format, payload) "
                    "VALUES (:event_id, :job_id, :now, :now, 'http.request', 'info', "
                    "'legacy.jsonl', 'jsonl', '{}')"
                ),
                {"event_id": event_id, "job_id": job1_id, "now": now},
            )
            conn.execute(
                text(
                    "INSERT INTO findings "
                    "(finding_id, job_id, rule_id, rule_version, title, description, severity, "
                    "subject, window_start, window_end, threshold, observed_value, created_at) "
                    "VALUES (:finding_id, :job_id, 'web.environment-file-probe', '1.0.0', "
                    "'Probe', 'Desc', 'medium', 'ip=192.0.2.1', :now, :now, 1, 1, :now)"
                ),
                {"finding_id": finding_id, "job_id": job1_id, "now": now},
            )
            conn.execute(
                text(
                    "INSERT INTO finding_evidence "
                    "(evidence_id, finding_id, event_id, ordinal, timestamp) "
                    "VALUES "
                    "('cccccccc-cccc-4ccc-8ccc-cccccccccccc', :finding_id, :event_id, 0, :now)"
                ),
                {"finding_id": finding_id, "event_id": event_id, "now": now},
            )
            conn.execute(
                text(
                    "INSERT INTO job_stage_metrics "
                    "(metric_id, job_id, stage, record_count, duration_seconds, spill_bytes) "
                    "VALUES ('dddddddd-dddd-4ddd-8ddd-dddddddddddd', :job_id, 'parse', 1, 0.1, 0)"
                ),
                {"job_id": job1_id},
            )
    finally:
        engine.dispose()

    command.upgrade(config, "head")

    engine = create_engine(db_url)
    try:
        with engine.begin() as conn:
            conn.execute(text("PRAGMA foreign_keys=ON"))
            assert conn.execute(text("PRAGMA foreign_key_check")).fetchall() == []
            ev_job_id = conn.execute(text("SELECT job_id FROM finding_evidence")).scalar_one()
            assert ev_job_id == job1_id

            # Insert second job reusing the exact same event_id and finding_id.
            conn.execute(
                text(
                    "INSERT INTO analysis_jobs "
                    "(job_id, source_name, status, created_at, input_records, parsed_events, "
                    "issue_count, finding_count, engine_version) "
                    "VALUES (:job_id, 'second.jsonl', 'succeeded', :now, 1, 1, 0, 1, '0.1.0')"
                ),
                {"job_id": job2_id, "now": now},
            )
            conn.execute(
                text(
                    "INSERT INTO log_events "
                    "(event_id, job_id, timestamp, observed_at, event_type, severity, "
                    "source_name, source_format, payload) "
                    "VALUES (:event_id, :job_id, :now, :now, 'http.request', 'info', "
                    "'second.jsonl', 'jsonl', '{}')"
                ),
                {"event_id": event_id, "job_id": job2_id, "now": now},
            )
            conn.execute(
                text(
                    "INSERT INTO findings "
                    "(finding_id, job_id, rule_id, rule_version, title, description, severity, "
                    "subject, window_start, window_end, threshold, observed_value, created_at) "
                    "VALUES (:finding_id, :job_id, 'web.environment-file-probe', '1.0.0', "
                    "'Probe', 'Desc', 'medium', 'ip=192.0.2.1', :now, :now, 1, 1, :now)"
                ),
                {"finding_id": finding_id, "job_id": job2_id, "now": now},
            )
            conn.execute(
                text(
                    "INSERT INTO finding_evidence "
                    "(evidence_id, job_id, finding_id, event_id, ordinal, timestamp) "
                    "VALUES "
                    "('eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee', "
                    ":job_id, :finding_id, :event_id, 0, :now)"
                ),
                {"job_id": job2_id, "finding_id": finding_id, "event_id": event_id, "now": now},
            )
    finally:
        engine.dispose()

    # Downgrade must refuse when cross-job duplicates exist.
    with pytest.raises(RuntimeError, match="cross-job duplicate"):
        command.downgrade(config, "0001_initial")

    # Remove job2 rows so no cross-job duplicates remain; downgrade should then succeed.
    engine = create_engine(db_url)
    try:
        with engine.begin() as conn:
            conn.execute(text("PRAGMA foreign_keys=ON"))
            conn.execute(text("DELETE FROM analysis_jobs WHERE job_id = :id"), {"id": job2_id})
    finally:
        engine.dispose()

    command.downgrade(config, "0001_initial")
