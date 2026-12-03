"""Job-scoped composite primary keys for events, findings, and evidence.

Revision ID: 0002_job_scoped_identities
Revises: 0001_initial

Downgrade limitation:
If multiple jobs contain the same event_id or finding_id after upgrading,
downgrading to global single-column primary keys is unsafe and will raise
RuntimeError rather than silently dropping or merging records.
"""

import sqlalchemy as sa
from alembic import op

revision = "0002_job_scoped_identities"
down_revision = "0001_initial"
branch_labels = None
depends_on = None

_NAMING_CONVENTION = {
    "pk": "pk_%(table_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
}


def _drop_all_fks(
    batch_op, table_name: str, bind, *, naming_convention: dict | None = None
) -> None:
    inspector = sa.inspect(bind)
    for fk in inspector.get_foreign_keys(table_name):
        name = fk.get("name")
        if not name and naming_convention and fk.get("constrained_columns"):
            name = f"fk_{table_name}_{fk['constrained_columns'][0]}_{fk['referred_table']}"
        if name:
            batch_op.drop_constraint(name, type_="foreignkey")


def upgrade() -> None:
    bind = op.get_bind()

    # 1. Add nullable job_id to finding_evidence and backfill from findings.
    op.add_column("finding_evidence", sa.Column("job_id", sa.String(36), nullable=True))
    op.execute(
        sa.text(
            "UPDATE finding_evidence "
            "SET job_id = (SELECT f.job_id FROM findings f "
            "WHERE f.finding_id = finding_evidence.finding_id)"
        )
    )

    missing_job_count = bind.execute(
        sa.text("SELECT COUNT(*) FROM finding_evidence WHERE job_id IS NULL")
    ).scalar_one()
    if missing_job_count:
        raise RuntimeError(
            f"Cannot migrate finding_evidence: {missing_job_count} rows lack an owning finding"
        )

    orphan_event_count = bind.execute(
        sa.text(
            "SELECT COUNT(*) FROM finding_evidence fe "
            "WHERE NOT EXISTS ("
            "  SELECT 1 FROM log_events le "
            "  WHERE le.job_id = fe.job_id AND le.event_id = fe.event_id"
            ")"
        )
    ).scalar_one()
    if orphan_event_count:
        raise RuntimeError(
            f"Cannot migrate finding_evidence: {orphan_event_count} rows reference "
            "events outside their finding's job"
        )

    # 2. Detach finding_evidence FKs and old unique/index before altering parent PKs.
    with op.batch_alter_table(
        "finding_evidence", recreate="always", naming_convention=_NAMING_CONVENTION
    ) as batch_op:
        _drop_all_fks(batch_op, "finding_evidence", bind, naming_convention=_NAMING_CONVENTION)
        batch_op.drop_constraint("uq_finding_evidence_ordinal", type_="unique")
        batch_op.drop_index("ix_finding_evidence_event")
        batch_op.alter_column("job_id", existing_type=sa.String(36), nullable=False)

    # 3. Replace log_events PK with composite (job_id, event_id).
    with op.batch_alter_table(
        "log_events", recreate="always", naming_convention=_NAMING_CONVENTION
    ) as batch_op:
        batch_op.drop_constraint("uq_log_events_job_event", type_="unique")
        pk = sa.inspect(bind).get_pk_constraint("log_events")
        pk_name = (pk or {}).get("name") or "pk_log_events"
        batch_op.drop_constraint(pk_name, type_="primary")
        batch_op.create_primary_key("pk_log_events", ["job_id", "event_id"])

    # 4. Replace findings PK with composite (job_id, finding_id).
    with op.batch_alter_table(
        "findings", recreate="always", naming_convention=_NAMING_CONVENTION
    ) as batch_op:
        pk = sa.inspect(bind).get_pk_constraint("findings")
        pk_name = (pk or {}).get("name") or "pk_findings"
        batch_op.drop_constraint(pk_name, type_="primary")
        batch_op.create_primary_key("pk_findings", ["job_id", "finding_id"])

    # 5. Add composite FKs, composite unique ordinal, and job-scoped index to finding_evidence.
    with op.batch_alter_table("finding_evidence", recreate="always") as batch_op:
        batch_op.create_foreign_key(
            "fk_finding_evidence_finding",
            "findings",
            ["job_id", "finding_id"],
            ["job_id", "finding_id"],
            ondelete="CASCADE",
        )
        batch_op.create_foreign_key(
            "fk_finding_evidence_event",
            "log_events",
            ["job_id", "event_id"],
            ["job_id", "event_id"],
            ondelete="RESTRICT",
        )
        batch_op.create_unique_constraint(
            "uq_finding_evidence_ordinal", ["job_id", "finding_id", "ordinal"]
        )
        batch_op.create_index("ix_finding_evidence_job_event", ["job_id", "event_id"])

    if bind.dialect.name == "sqlite":
        violations = bind.execute(sa.text("PRAGMA foreign_key_check")).fetchall()
        if violations:
            raise RuntimeError(f"SQLite foreign_key_check failed after upgrade: {violations}")


def downgrade() -> None:
    bind = op.get_bind()

    dup_event = bind.execute(
        sa.text("SELECT event_id FROM log_events GROUP BY event_id HAVING COUNT(*) > 1 LIMIT 1")
    ).first()
    if dup_event is not None:
        raise RuntimeError(
            "Cannot downgrade to global event_id primary key: cross-job duplicate event_id exists"
        )

    dup_finding = bind.execute(
        sa.text("SELECT finding_id FROM findings GROUP BY finding_id HAVING COUNT(*) > 1 LIMIT 1")
    ).first()
    if dup_finding is not None:
        raise RuntimeError(
            "Cannot downgrade to global finding_id primary key: cross-job duplicate finding_id "
            "exists"
        )

    with op.batch_alter_table("finding_evidence", recreate="always") as batch_op:
        batch_op.drop_constraint("fk_finding_evidence_finding", type_="foreignkey")
        batch_op.drop_constraint("fk_finding_evidence_event", type_="foreignkey")
        batch_op.drop_constraint("uq_finding_evidence_ordinal", type_="unique")
        batch_op.drop_index("ix_finding_evidence_job_event")

    with op.batch_alter_table(
        "findings", recreate="always", naming_convention=_NAMING_CONVENTION
    ) as batch_op:
        pk = sa.inspect(bind).get_pk_constraint("findings")
        pk_name = (pk or {}).get("name") or "pk_findings"
        batch_op.drop_constraint(pk_name, type_="primary")
        batch_op.create_primary_key("pk_findings", ["finding_id"])

    with op.batch_alter_table(
        "log_events", recreate="always", naming_convention=_NAMING_CONVENTION
    ) as batch_op:
        pk = sa.inspect(bind).get_pk_constraint("log_events")
        pk_name = (pk or {}).get("name") or "pk_log_events"
        batch_op.drop_constraint(pk_name, type_="primary")
        batch_op.create_primary_key("pk_log_events", ["event_id"])
        batch_op.create_unique_constraint("uq_log_events_job_event", ["job_id", "event_id"])

    with op.batch_alter_table("finding_evidence", recreate="always") as batch_op:
        batch_op.drop_column("job_id")
        batch_op.create_foreign_key(
            "fk_finding_evidence_finding",
            "findings",
            ["finding_id"],
            ["finding_id"],
            ondelete="CASCADE",
        )
        batch_op.create_foreign_key(
            "fk_finding_evidence_event",
            "log_events",
            ["event_id"],
            ["event_id"],
            ondelete="RESTRICT",
        )
        batch_op.create_unique_constraint("uq_finding_evidence_ordinal", ["finding_id", "ordinal"])
        batch_op.create_index("ix_finding_evidence_event", ["event_id"])

    if bind.dialect.name == "sqlite":
        violations = bind.execute(sa.text("PRAGMA foreign_key_check")).fetchall()
        if violations:
            raise RuntimeError(f"SQLite foreign_key_check failed after downgrade: {violations}")
