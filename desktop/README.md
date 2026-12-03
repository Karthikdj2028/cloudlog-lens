# CloudLog Lens Desktop (Tauri v2)

Native macOS desktop host for CloudLog Lens built with **Tauri v2** (`tauri` 2.13, `tauri-build` 2.8) and the shared React frontend (`frontend/dist`).

> **Current status (M6.2.3):** Rust-managed Python sidecar lifecycle, readiness/health handshake, and authenticated forwarding for the 5 allowlisted `GET` IPC commands are implemented. **File upload transport (`upload_log` → `upload_transport_not_ready`) and PyInstaller sidecar packaging belong to M6.2.4+.**

## Directory structure

```text
desktop/
├── README.md
└── src-tauri/
    ├── Cargo.toml
    ├── build.rs
    ├── tauri.conf.json
    ├── capabilities/
    │   └── default.json
    └── src/
        ├── main.rs        # Binary entrypoint
        ├── lib.rs         # Tauri builder, non-blocking sidecar setup, RunEvent::Exit shutdown
        ├── security.rs    # 32-byte OS CSPRNG DesktopToken (ZeroizeOnDrop), constant-time verify, allowlist
        ├── sidecar.rs     # Process spawn, env_clear() allowlist, stdout/stderr draining, health poll, SIGTERM/SIGKILL
        └── commands.rs    # Typed IPC commands (5 GETs forwarded with X-CloudLog-Token; upload_log unavailable)
```

## Sidecar lifecycle & security boundary

- **Executable resolution (CWD-independent & cross-platform)**:
  - Development: `CLOUDLOG_PYTHON` if set, otherwise `.venv/bin/python` on Unix/macOS or `.venv\Scripts\python.exe` on Windows (falling back to sibling `cloudlog-lens` venv, then `python3` on Unix or `python` on Windows), running `-m app.sidecar` with `PYTHONPATH` joined via `std::env::join_paths`.
  - Packaged (M6.4+): `cloudlog-backend` (`cloudlog-backend.exe` on Windows) sibling to the desktop executable.
- **Environment sanitization**: Uses `Command::env_clear()`, passing only `CLOUDLOG_DESKTOP_TOKEN`, `CLOUDLOG_HOST=127.0.0.1`, `CLOUDLOG_PORT=0`, `CLOUDLOG_DATA_DIR`, `PYTHONUNBUFFERED=1`, platform temp vars (`TMPDIR` on Unix, `TEMP`/`TMP` on Windows via `std::env::temp_dir()`), minimal Windows system variables (`SYSTEMROOT`, `WINDIR`, `COMSPEC`, `PATHEXT`) on Windows, and dev `PYTHONPATH`/`PATH`. On Windows, spawns with `CREATE_NO_WINDOW` (`0x08000000`).
- **Readiness & health handshake**: Strictly parses `CLOUDLOG_SIDECAR_READY host=127.0.0.1 port=<1..=65535>`, then polls `GET http://127.0.0.1:<port>/api/v1/health` (bounded 10s timeout) while checking `Child::try_wait()`.
- **Host & token protection**: Backend validates loopback `Host` headers (`421` on mismatch) and `X-CloudLog-Token` via `hmac.compare_digest()` on all protected routes. WebView JS never receives the token or sidecar port.
- **Graceful shutdown**: On Unix/macOS, sends `SIGTERM`, waits up to 3s, then falls back to `SIGKILL` and reaps the child. On Windows, terminates and reaps the child directly without a 3s un-signaled wait. Note: forced OS termination (`kill -9`) of the parent process or power loss cannot be guaranteed to trigger graceful cleanup.

## Verification commands

```bash
cd desktop/src-tauri
cargo fmt --check
cargo test
```
