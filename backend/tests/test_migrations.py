from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError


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


def test_migrated_composite_foreign_keys_reject_cross_job_evidence(tmp_path, monkeypatch):
    monkeypatch.delenv("CLOUDLOG_DATABASE_URL", raising=False)
    database_path = tmp_path / "migration-fk-test.sqlite"
    db_url = f"sqlite:///{database_path.as_posix()}"

    alembic_ini = Path(__file__).resolve().parents[1] / "alembic.ini"
    config = Config(str(alembic_ini))
    config.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(config, "head")

    now = datetime(2026, 11, 25, 10, 0, tzinfo=UTC).isoformat()
    job_a = "11111111-1111-4111-8111-11111111111a"
    job_b = "22222222-2222-4222-8222-22222222222b"
    event_a = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
    event_b = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
    finding_a = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
    finding_b = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

    engine = create_engine(db_url)
    try:
        with engine.begin() as conn:
            conn.execute(text("PRAGMA foreign_keys=ON"))
            for jid, name in ((job_a, "a.jsonl"), (job_b, "b.jsonl")):
                conn.execute(
                    text(
                        "INSERT INTO analysis_jobs "
                        "(job_id, source_name, status, created_at, input_records, parsed_events, "
                        "issue_count, finding_count, engine_version) "
                        "VALUES (:jid, :name, 'succeeded', :now, 1, 1, 0, 1, '0.1.0')"
                    ),
                    {"jid": jid, "name": name, "now": now},
                )
            for jid, eid in ((job_a, event_a), (job_b, event_b)):
                conn.execute(
                    text(
                        "INSERT INTO log_events "
                        "(job_id, event_id, timestamp, observed_at, event_type, severity, "
                        "source_name, source_format, payload) "
                        "VALUES "
                        "(:jid, :eid, :now, :now, 'http.request', 'info', 's', 'jsonl', '{}')"
                    ),
                    {"jid": jid, "eid": eid, "now": now},
                )
            for jid, fid in ((job_a, finding_a), (job_b, finding_b)):
                conn.execute(
                    text(
                        "INSERT INTO findings "
                        "(job_id, finding_id, rule_id, rule_version, title, description, severity, "
                        "subject, window_start, window_end, threshold, observed_value, created_at) "
                        "VALUES (:jid, :fid, 'web.environment-file-probe', '1.0.0', "
                        "'Probe', 'Desc', 'medium', 'ip=192.0.2.1', :now, :now, 1, 1, :now)"
                    ),
                    {"jid": jid, "fid": fid, "now": now},
                )
            # Valid same-job evidence must succeed.
            conn.execute(
                text(
                    "INSERT INTO finding_evidence "
                    "(evidence_id, job_id, finding_id, event_id, ordinal, timestamp) "
                    "VALUES ('eeeeeeee-eeee-4eee-8eee-000000000001', :jid, :fid, :eid, 0, :now)"
                ),
                {"jid": job_a, "fid": finding_a, "eid": event_a, "now": now},
            )

        # Mismatched cross-job evidence (Job A's finding referencing Job B's event) must fail.
        with pytest.raises(IntegrityError):
            with engine.begin() as conn:
                conn.execute(text("PRAGMA foreign_keys=ON"))
                conn.execute(
                    text(
                        "INSERT INTO finding_evidence "
                        "(evidence_id, job_id, finding_id, event_id, ordinal, timestamp) "
                        "VALUES ('eeeeeeee-eeee-4eee-8eee-000000000002', :jid, :fid, :eid, 1, :now)"
                    ),
                    {"jid": job_a, "fid": finding_a, "eid": event_b, "now": now},
                )

        with engine.begin() as conn:
            conn.execute(text("PRAGMA foreign_keys=ON"))
            assert conn.execute(text("PRAGMA foreign_key_check")).fetchall() == []
    finally:
        engine.dispose()
