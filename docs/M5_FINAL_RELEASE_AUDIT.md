# CloudLog Lens — M5 Final Release Audit

**Branch:** `feat/m5-web-mvp`
**Baseline Commit:** `d7db2d23bd61e55f17230047d0c733ddc862eef6` (plus uncommitted M5.2 responsive polish & documentation updates)
**Verdict:** **PASS**

---

## 1. Automated Verification

- **Pytest (`uv run pytest engine/tests backend/tests -v`)**: **77 passed, 3 subtests passed** in 0.66s (`0` failed, `0` skipped).
- **Ruff Lint (`uv run ruff check engine/src engine/tests backend/app backend/tests`)**: **All checks passed**.
- **Ruff Format (`uv run ruff format --check engine/src engine/tests backend/app backend/tests`)**: **53 files already formatted**.
- **Frontend (`cd frontend && npm run typecheck && npm run build`)**: **Passed** (`tsc --noEmit` and `vite build` succeeded; no standalone frontend unit test script is configured in `frontend/package.json`).

---

## 2. Release Audit Checklist

| Area | Verification Evidence | Verdict |
|---|---|---|
| 1,075-record demo upload | `demo-data/cloudlog-50-users.jsonl` uploaded via `/api/v1/jobs/upload?format=jsonl` (`job_id: cae4c69f...`, `4800c3b5...`); `status=succeeded`, `input_records=1075`, `parsed_events=1075`, `finding_count=115`. | PASS |
| Duplicate `event_id` handling | Intra-job duplicates retained first occurrence, skipped subsequent occurrences, emitted `IngestionIssueCode.DUPLICATE_EVENT_ID` with preserved source coordinates (or `None` for direct `CanonicalEvent`), and incremented `issue_count` without inflating detections. | PASS |
| Redaction & filename sanitization | `attributes.password` redacted to `"[REDACTED]"` before persistence; `../../evil_dup.jsonl` sanitized to `evil_dup.jsonl`; `backend/data/uploads/` cleaned up (`[]`). | PASS |
| Dashboard / DB parity & refresh | After `page.reload()`, UI metrics `['2151', '230', '5', '5']` matched direct read-only SQLite counts `[2151, 230, 5, 5]` (`log_events`, `findings`, `analysis_jobs`, `succeeded` jobs). | PASS |
| Findings, evidence, search & filter | Finding cards displayed severity, rule ID, threshold, observed count, and evidence count; `severity=high` + search `auth` filtered findings accurately. | PASS |
| Event Explorer | Selecting `cloudlog-50-users.jsonl` loaded normalized events (`200 events displayed · Maximum 200 loaded`). | PASS |
| Error & boundary handling | Empty file (`400`), unsupported format (`422`), invalid job ID (`400`), nonexistent job ID (`404`), malformed Apache/Nginx (`succeeded`, `issue_count=1`, `parsed_events=0`), UI error alert banner verified. | PASS |
| Cross-job identity & migration FK | `0002_job_scoped_identities` composite PKs `(job_id, event_id)` & `(job_id, finding_id)` and composite FKs on `finding_evidence` reject mismatched cross-job evidence with `IntegrityError` and pass `PRAGMA foreign_key_check`. | PASS |
| Mobile & desktop UI (M5.2) | All 4 nav items visible and keyboard-focusable on `390×844` (`scrollWidth=390`, no page overflow); `.table-wrap` framed for touch scroll; `0` console errors, `0` page errors, `0` failed requests. | PASS |

---

## 3. Known Limitations

- M6 Desktop MVP (Tauri v2 + Rust sidecar) is not implemented and is blocked in this environment because `cargo`/`rustc` are not installed.
- M7 Hosted multi-tenant PostgreSQL mode, user authentication, and workspace authorization are future roadmap scope.
- `frontend/package.json` has `typecheck` and `build` scripts only (no standalone frontend unit test runner).
- Intra-job duplicate `event_id` tracking holds a `set[str]` of seen IDs per job (bounded by the 100 MB default upload limit).
