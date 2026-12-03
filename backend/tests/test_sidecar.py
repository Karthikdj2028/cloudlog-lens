from __future__ import annotations

import hmac
import logging
import os
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.request

import pytest
from alembic import command
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.config import (
    DEFAULT_MAX_UPLOAD_BYTES,
    DESKTOP_TOKEN_HEADER,
    MIN_DESKTOP_TOKEN_BYTES,
    ROOT_DIR,
    AppSettings,
    load_settings,
    resolve_alembic_paths,
    resolve_data_dir,
    validate_desktop_token,
)
from app.main import build_alembic_config, create_app
from app.sidecar import bind_loopback_socket, main, run_sidecar, validate_loopback_host


def test_storage_configuration_defaults_and_overrides(tmp_path, monkeypatch):
    monkeypatch.delenv("CLOUDLOG_DATA_DIR", raising=False)
    monkeypatch.delenv("CLOUDLOG_DATABASE_URL", raising=False)
    assert resolve_data_dir() == (ROOT_DIR / "backend" / "data").resolve()

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("CLOUDLOG_DATA_DIR", "relative-data-dir")
    settings = load_settings()
    assert settings.data_dir == (tmp_path / "relative-data-dir").resolve()
    assert settings.upload_dir == settings.data_dir / "uploads"
    expected_db = f"sqlite:///{(settings.data_dir / 'cloudlog_lens.db').as_posix()}"
    assert settings.database_url == expected_db

    custom_db = f"sqlite:///{(tmp_path / 'custom.sqlite').as_posix()}"
    monkeypatch.setenv("CLOUDLOG_DATABASE_URL", custom_db)
    assert load_settings().database_url == custom_db


def test_alembic_paths_resolve_from_different_cwd(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    ini_path, script_path = resolve_alembic_paths()
    assert ini_path.is_file()
    assert (script_path / "env.py").is_file()

    data_dir = tmp_path / "app-data"
    data_dir.mkdir()
    monkeypatch.setenv("CLOUDLOG_DATA_DIR", str(data_dir))
    monkeypatch.delenv("CLOUDLOG_DATABASE_URL", raising=False)
    settings = load_settings()
    config = build_alembic_config(settings)
    command.upgrade(config, "head")
    assert (data_dir / "cloudlog_lens.db").is_file()


def test_desktop_token_auth_and_constant_time_comparison(tmp_path, monkeypatch, caplog):
    from app.api import routes as api_routes
    from app.core.database import build_engine, build_session_factory
    from app.models import Base

    db_path = tmp_path / "auth-test.sqlite"
    test_engine = build_engine(f"sqlite:///{db_path.as_posix()}")
    Base.metadata.create_all(test_engine)
    monkeypatch.setattr(api_routes, "SessionFactory", build_session_factory(test_engine))

    try:
        # Browser mode (desktop_token=None): unauthenticated access preserved.
        browser_client = TestClient(create_app(desktop_token=None))
        assert browser_client.get("/api/v1/health").status_code == 200
        assert browser_client.get("/api/v1/dashboard/summary").status_code == 200

        # Desktop mode: health is open & minimal; API routes require X-CloudLog-Token.
        secret = "super-secret-desktop-token-99999"
        compare_calls: list[tuple[bytes, bytes]] = []
        real_compare = hmac.compare_digest

        def spy_compare(a: bytes, b: bytes) -> bool:
            compare_calls.append((a, b))
            return real_compare(a, b)

        monkeypatch.setattr(hmac, "compare_digest", spy_compare)

        with caplog.at_level(logging.DEBUG):
            desktop_client = TestClient(
                create_app(desktop_token=secret), base_url="http://127.0.0.1"
            )

            health = desktop_client.get("/api/v1/health")
            assert health.status_code == 200
            assert set(health.json().keys()) == {"status", "service", "version"}

            missing = desktop_client.get("/api/v1/dashboard/summary")
            assert missing.status_code == 401
            assert secret not in missing.text

            wrong = desktop_client.get(
                "/api/v1/dashboard/summary",
                headers={DESKTOP_TOKEN_HEADER: "wrong-token"},
            )
            assert wrong.status_code == 401
            assert secret not in wrong.text

            valid = desktop_client.get(
                "/api/v1/dashboard/summary",
                headers={DESKTOP_TOKEN_HEADER: secret},
            )
            assert valid.status_code == 200
            assert len(compare_calls) >= 2
            assert secret not in caplog.text
    finally:
        test_engine.dispose()


def test_sidecar_loopback_validation_and_missing_token_rejection(monkeypatch):
    assert validate_loopback_host("127.0.0.1") == "127.0.0.1"
    with pytest.raises(ValueError, match="loopback"):
        validate_loopback_host("0.0.0.0")
    with pytest.raises(ValueError, match="loopback"):
        validate_loopback_host("192.168.1.50")

    sock = bind_loopback_socket("127.0.0.1", 0)
    try:
        assert sock.getsockname()[0] == "127.0.0.1"
        assert sock.getsockname()[1] > 0
    finally:
        sock.close()

    monkeypatch.delenv("CLOUDLOG_DESKTOP_TOKEN", raising=False)
    with pytest.raises(ValueError, match="CLOUDLOG_DESKTOP_TOKEN"):
        run_sidecar(require_token=True)

    assert main(["--token", "never-allow-argv"]) == 2


def test_sidecar_subprocess_ephemeral_port_auth_and_clean_shutdown(tmp_path):
    backend_dir = ROOT_DIR / "backend"
    engine_src = ROOT_DIR / "engine" / "src"
    data_dir = tmp_path / "sidecar-data"
    secret = "ephemeral-sidecar-secret-abcdef123456"

    env = os.environ.copy()
    env["PYTHONPATH"] = f"{backend_dir}{os.pathsep}{engine_src}"
    env["CLOUDLOG_DATA_DIR"] = str(data_dir)
    env["CLOUDLOG_HOST"] = "127.0.0.1"
    env["CLOUDLOG_PORT"] = "0"
    env["CLOUDLOG_DESKTOP_TOKEN"] = secret
    env.pop("CLOUDLOG_DATABASE_URL", None)

    proc = subprocess.Popen(
        [sys.executable, "-m", "app.sidecar"],
        cwd=str(tmp_path),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert proc.stdout is not None
        ready_line = ""
        for _ in range(20):
            line = proc.stdout.readline()
            if not line:
                break
            if line.startswith("CLOUDLOG_SIDECAR_READY"):
                ready_line = line.strip()
                break
        assert ready_line.startswith("CLOUDLOG_SIDECAR_READY host=127.0.0.1 port=")
        assert secret not in ready_line
        port = int(ready_line.split("port=")[1])

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/health", timeout=5) as resp:
            assert resp.status == 200

        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/api/v1/dashboard/summary", timeout=5)
        assert exc_info.value.code == 401

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/dashboard/summary",
            headers={DESKTOP_TOKEN_HEADER: secret},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200

        assert (data_dir / "cloudlog_lens.db").is_file()
        assert (data_dir / "uploads").is_dir()
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_desktop_token_strength_and_whitespace_validation(monkeypatch):
    assert validate_desktop_token(None) is None
    assert validate_desktop_token("a" * MIN_DESKTOP_TOKEN_BYTES) == "a" * MIN_DESKTOP_TOKEN_BYTES
    # 16 two-byte UTF-8 characters == 32 UTF-8 bytes
    assert validate_desktop_token("ä" * 16) == "ä" * 16

    for bad in ("", "   ", "short-token"):
        with pytest.raises(ValueError) as exc_info:
            validate_desktop_token(bad)
        if bad.strip():
            assert bad not in str(exc_info.value)

    monkeypatch.setenv("CLOUDLOG_DESKTOP_TOKEN", "too-short")
    with pytest.raises(ValueError, match="32 UTF-8 bytes"):
        load_settings()

    monkeypatch.setenv("CLOUDLOG_DESKTOP_TOKEN", "   ")
    with pytest.raises(ValueError, match="empty or whitespace"):
        load_settings()

    with pytest.raises(ValueError, match="32 UTF-8 bytes"):
        create_app(desktop_token="too-short")

    with pytest.raises(ValueError, match="32 UTF-8 bytes"):
        run_sidecar(desktop_token="too-short", require_token=True)


def test_health_bypass_is_restricted_to_get_and_options():
    secret = "valid-32-byte-desktop-token-12345"
    client = TestClient(create_app(desktop_token=secret), base_url="http://127.0.0.1")

    assert client.get("/api/v1/health").status_code == 200
    assert (
        client.options(
            "/api/v1/health",
            headers={
                "Origin": "http://127.0.0.1:5173",
                "Access-Control-Request-Method": "GET",
            },
        ).status_code
        == 200
    )
    for method in ("post", "put", "patch", "delete"):
        resp = getattr(client, method)("/api/v1/health")
        assert resp.status_code == 401


def test_alembic_config_url_is_authoritative_over_env_var(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    decoy_db = tmp_path / "decoy.sqlite"
    target_db = tmp_path / "authoritative.sqlite"
    monkeypatch.setenv("CLOUDLOG_DATABASE_URL", f"sqlite:///{decoy_db.as_posix()}")

    ini_path, script_path = resolve_alembic_paths()
    settings = AppSettings(
        data_dir=tmp_path,
        upload_dir=tmp_path / "uploads",
        database_url=f"sqlite:///{target_db.as_posix()}",
        alembic_ini_path=ini_path,
        alembic_script_location=script_path,
        desktop_token=None,
    )
    command.upgrade(build_alembic_config(settings), "head")
    assert target_db.is_file()
    assert not decoy_db.exists()


def test_centralized_upload_limit_and_default_limit(tmp_path, monkeypatch):
    monkeypatch.delenv("CLOUDLOG_MAX_UPLOAD_BYTES", raising=False)
    assert load_settings().max_upload_bytes == DEFAULT_MAX_UPLOAD_BYTES == 100 * 1024 * 1024

    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setenv("CLOUDLOG_DATA_DIR", str(data_dir))
    monkeypatch.setenv("CLOUDLOG_MAX_UPLOAD_BYTES", "16")
    monkeypatch.delenv("CLOUDLOG_DESKTOP_TOKEN", raising=False)
    monkeypatch.delenv("CLOUDLOG_DATABASE_URL", raising=False)
    settings = load_settings()
    assert settings.max_upload_bytes == 16

    with TestClient(create_app(settings=settings)) as client:
        too_big = client.post(
            "/api/v1/jobs/upload?format=jsonl",
            files={"file": ("big.jsonl", b"x" * 17, "application/x-ndjson")},
        )
        assert too_big.status_code == 413
        assert list(settings.upload_dir.glob("*")) == []

        within_limit = client.post(
            "/api/v1/jobs/upload?format=jsonl",
            files={"file": ("ok.jsonl", b'{"bad": "json"}\n', "application/x-ndjson")},
        )
        assert within_limit.status_code == 202


def test_app_owned_database_migrates_serves_queries_enforces_fk_and_disposes(tmp_path, monkeypatch):
    ini_path, script_path = resolve_alembic_paths()
    db_path = tmp_path / "owned-app.sqlite"
    data_dir = tmp_path / "data"
    token = "app-owned-db-secret-token-123456"
    settings = AppSettings(
        data_dir=data_dir,
        upload_dir=data_dir / "uploads",
        database_url=f"sqlite:///{db_path.as_posix()}",
        alembic_ini_path=ini_path,
        alembic_script_location=script_path,
        desktop_token=token,
    )
    app_instance = create_app(settings=settings)
    dispose_calls = 0
    real_dispose = app_instance.state.engine.dispose

    def spy_dispose():
        nonlocal dispose_calls
        dispose_calls += 1
        return real_dispose()

    monkeypatch.setattr(app_instance.state.engine, "dispose", spy_dispose)

    with app_instance.state.engine.connect() as conn:
        assert conn.execute(text("PRAGMA foreign_keys")).scalar_one() == 1

    jsonl_payload = (
        b'{"timestamp":"2026-11-25T10:00:00Z","event_id":"11111111-1111-4111-8111-111111111111",'
        b'"event_type":"http.request","client_ip":"192.0.2.10",'
        b'"http":{"method":"GET","target":"/.env","status_code":404}}\n'
    )
    headers = {DESKTOP_TOKEN_HEADER: token}
    with TestClient(app_instance, base_url="http://127.0.0.1") as client:
        up = client.post(
            "/api/v1/jobs/upload?format=jsonl",
            headers=headers,
            files={"file": ("probe.jsonl", jsonl_payload, "application/x-ndjson")},
        )
        assert up.status_code == 202
        job_id = up.json()["job_id"]
        summary = client.get("/api/v1/dashboard/summary", headers=headers).json()
        assert summary["total_jobs"] == 1
        assert summary["total_events"] == 1
        assert summary["total_findings"] == 1
        assert (
            len(client.get(f"/api/v1/jobs/{job_id}/events", headers=headers).json()["items"]) == 1
        )

    assert dispose_calls == 1

    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        assert con.execute("SELECT COUNT(*) FROM analysis_jobs").fetchone()[0] == 1
        assert con.execute("SELECT COUNT(*) FROM log_events").fetchone()[0] == 1
        assert con.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    finally:
        con.close()


def test_two_apps_with_different_settings_remain_isolated(tmp_path):
    ini_path, script_path = resolve_alembic_paths()
    db1 = tmp_path / "app1.sqlite"
    db2 = tmp_path / "app2.sqlite"
    s1 = AppSettings(
        data_dir=tmp_path / "d1",
        upload_dir=tmp_path / "d1" / "uploads",
        database_url=f"sqlite:///{db1.as_posix()}",
        alembic_ini_path=ini_path,
        alembic_script_location=script_path,
        desktop_token=None,
    )
    s2 = AppSettings(
        data_dir=tmp_path / "d2",
        upload_dir=tmp_path / "d2" / "uploads",
        database_url=f"sqlite:///{db2.as_posix()}",
        alembic_ini_path=ini_path,
        alembic_script_location=script_path,
        desktop_token=None,
    )
    app1 = create_app(settings=s1)
    app2 = create_app(settings=s2)
    assert app1.state.engine is not app2.state.engine

    payload = (
        b'{"timestamp":"2026-11-25T10:00:00Z","event_type":"http.request",'
        b'"http":{"method":"GET","target":"/ok","status_code":200}}\n'
    )
    with TestClient(app1) as c1, TestClient(app2) as c2:
        assert (
            c1.post(
                "/api/v1/jobs/upload?format=jsonl",
                files={"file": ("one.jsonl", payload, "application/x-ndjson")},
            ).status_code
            == 202
        )
        assert c1.get("/api/v1/dashboard/summary").json()["total_events"] == 1
        assert c2.get("/api/v1/dashboard/summary").json()["total_events"] == 0


def test_desktop_mode_validates_loopback_host_header():
    secret = "valid-32-byte-desktop-token-12345"
    desktop_client = TestClient(create_app(desktop_token=secret))

    for good_host in ("127.0.0.1", "127.0.0.1:8001", "localhost", "localhost:54321", "[::1]:8001"):
        resp = desktop_client.get("/api/v1/health", headers={"Host": good_host})
        assert resp.status_code == 200, good_host

    for bad_host in (
        "evil.example",
        "evil.example:8001",
        "127.0.0.1.evil.example",
        "192.168.1.10:8001",
        "0.0.0.0:8001",
        "127.0.0.1:99999",
    ):
        health_resp = desktop_client.get("/api/v1/health", headers={"Host": bad_host})
        assert health_resp.status_code == 421, bad_host
        api_resp = desktop_client.get(
            "/api/v1/dashboard/summary",
            headers={"Host": bad_host, DESKTOP_TOKEN_HEADER: secret},
        )
        assert api_resp.status_code == 421, bad_host

    # Browser mode (no desktop token) remains compatible.
    browser_client = TestClient(create_app(desktop_token=None))
    assert browser_client.get("/api/v1/health", headers={"Host": "testserver"}).status_code == 200
