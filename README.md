# CloudLog Lens

**A privacy-first log analytics and security investigation workspace powered by MapReduce.**

CloudLog Lens is a local-first platform for importing, normalizing, analyzing, and investigating infrastructure logs. It combines a React web client, a FastAPI application layer with SQLite/Alembic persistence, a framework-independent Python processing engine, and a planned Tauri desktop shell.

> **Current status:** M0–M5 (Web MVP, including M5.1/M5.1.1 job-scoped identities & structured duplicate-ID reporting, and M5.2 responsive polish) are implemented and verified. M6 (Tauri v2 desktop shell) and M7 (hosted PostgreSQL/auth) remain future work.

## Product principles

- Local-first and privacy-first: no telemetry by default, no automatic log uploads, and no external AI or reputation calls.
- Explainable analysis: findings carry rule identifiers, thresholds, time windows, and supporting evidence. A finding is an investigative lead, not proof of compromise.
- Real, bounded MapReduce: streaming ingestion, explicit map/shuffle/reduce stages, disk spill for large jobs, and sequential/parallel correctness parity.
- Shared web and desktop experience, with the desktop shell reusing the frontend.
- Modular monolith with a standalone processing engine; no premature microservices.

## Implemented M5 features

- **Processing Engine (`engine/`)**: Canonical Event v1.0 schema, field redaction & opt-in IP masking, bounded-memory streaming reader, Apache/Nginx Combined & JSON Lines parsers, sequential & spawn-multiprocessing MapReduce engine with disk spill, and deterministic detection rules (`auth.repeated_failures`, `http.server_error_burst`, `traffic.high_request_rate`, `web.*`).
- **Backend API (`backend/`)**: FastAPI `/api/v1` endpoints for health, log upload (`apache`, `nginx`, `jsonl`), dashboard summary, jobs, job events, and findings; SQLite persistence with Alembic migrations (`0001_initial`, `0002_job_scoped_identities`), job-scoped composite primary keys `(job_id, event_id)` and `(job_id, finding_id)`, and structured `IngestionIssueCode.DUPLICATE_EVENT_ID` reporting.
- **Web Dashboard (`frontend/`)**: React + TypeScript + Vite interface with `Overview`, `Analysis jobs`, `Findings` (severity filter & search), and `Event explorer`, plus responsive mobile layout.

## Repository architecture

- `engine/`: framework-independent Python event schema, parsers, MapReduce, and detection.
- `backend/`: FastAPI application, persistence boundary, Alembic migrations, and job orchestration.
- `frontend/`: React + TypeScript + Vite browser client.
- `desktop/`: planned Tauri v2 shell and Python sidecar lifecycle (deferred to M6).
- `docs/`: architecture, development, security, and audit specifications.
- `demo-data/` & `tests/fixtures/`: synthetic test datasets only.

See [System Architecture](docs/architecture/README.md), [Canonical Repository Structure](docs/architecture/repository-structure.md), and [Development Workflow](docs/development/README.md).

## Local startup & development

Start the FastAPI backend (runs Alembic migrations on startup):

```bash
uv run uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8001
```

Start the React/Vite frontend (proxies `/api` to `http://127.0.0.1:8001`):

```bash
cd frontend
npm install
npm run dev
```

Run tests and quality checks:

```bash
uv run pytest engine/tests backend/tests -v
uv run ruff check engine/src engine/tests backend/app backend/tests
uv run ruff format --check engine/src engine/tests backend/app backend/tests
cd frontend && npm run typecheck && npm run build
```

## Known limitations

- Desktop packaging (`desktop/`, Tauri v2 + Rust sidecar) is not yet implemented (M6).
- Hosted multi-tenant PostgreSQL mode, user authentication, and workspace authorization are future work (M7).
- Intra-job duplicate `event_id` tracking retains a `set[str]` of seen IDs per job (bounded by the 100 MB default upload limit).
- Frontend has `typecheck` and `build` scripts; no standalone frontend unit test runner is configured in `frontend/package.json`.

## License

License selection and publication will be finalized before the first distributable release.
