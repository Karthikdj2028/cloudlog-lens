"""Loopback-only desktop sidecar entrypoint for CloudLog Lens."""

from __future__ import annotations

import os
import socket
import sys
from collections.abc import Callable

import uvicorn

from app.core.config import load_settings, validate_desktop_token
from app.main import create_app

ALLOWED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def validate_loopback_host(host: str) -> str:
    """Reject non-loopback hosts so the sidecar is never exposed to a LAN."""
    normalized = host.strip()
    if normalized not in ALLOWED_LOOPBACK_HOSTS:
        raise ValueError(
            f"Sidecar host must be a loopback address ({', '.join(sorted(ALLOWED_LOOPBACK_HOSTS))})"
        )
    return normalized


def validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
        raise ValueError("port must be an integer between 0 and 65535")
    return port


def bind_loopback_socket(host: str, port: int) -> socket.socket:
    """Bind a TCP socket on loopback; supports port 0 for atomic ephemeral port selection."""
    safe_host = validate_loopback_host(host)
    safe_port = validate_port(port)
    family = socket.AF_INET6 if safe_host == "::1" else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((safe_host, safe_port))
        sock.listen(128)
        sock.set_inheritable(True)
    except Exception:
        sock.close()
        raise
    return sock


def run_sidecar(
    *,
    host: str | None = None,
    port: int | None = None,
    desktop_token: str | None = None,
    require_token: bool = True,
    on_ready: Callable[[str, int], None] | None = None,
) -> None:
    """Start the FastAPI sidecar bound to loopback with env-provided token authentication."""
    resolved_host = validate_loopback_host(host or os.getenv("CLOUDLOG_HOST", "127.0.0.1"))
    raw_port = os.getenv("CLOUDLOG_PORT", "0") if port is None else str(port)
    try:
        resolved_port = validate_port(int(raw_port))
    except ValueError as exc:
        raise ValueError("CLOUDLOG_PORT must be an integer between 0 and 65535") from exc

    raw_token = os.getenv("CLOUDLOG_DESKTOP_TOKEN") if desktop_token is None else desktop_token
    resolved_token = validate_desktop_token(raw_token) if raw_token is not None else None
    if require_token and resolved_token is None:
        raise ValueError("CLOUDLOG_DESKTOP_TOKEN is required in desktop sidecar mode")

    sock = bind_loopback_socket(resolved_host, resolved_port)
    actual_port = sock.getsockname()[1]
    try:
        settings = load_settings()
        application = create_app(desktop_token=resolved_token, settings=settings)
        config = uvicorn.Config(
            application,
            host=resolved_host,
            port=actual_port,
            log_level="info",
            access_log=False,
        )
        server = uvicorn.Server(config)
        if on_ready is not None:
            on_ready(resolved_host, actual_port)
        else:
            print(
                f"CLOUDLOG_SIDECAR_READY host={resolved_host} port={actual_port}",
                flush=True,
            )
        server.run(sockets=[sock])
    finally:
        sock.close()


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint; refuses arguments so tokens are never passed via argv."""
    args = sys.argv[1:] if argv is None else argv
    if args:
        print(
            "Sidecar does not accept CLI arguments; configure via environment variables.",
            file=sys.stderr,
        )
        return 2
    try:
        run_sidecar()
    except ValueError as exc:
        print(f"Sidecar configuration error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
