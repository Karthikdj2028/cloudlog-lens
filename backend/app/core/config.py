"""Local and desktop application configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[2]
ROOT_DIR = BACKEND_DIR.parent
PACKAGE_DIR = Path(__file__).resolve().parents[1]
DESKTOP_TOKEN_HEADER = "X-CloudLog-Token"
MIN_DESKTOP_TOKEN_BYTES = 32
DEFAULT_MAX_UPLOAD_BYTES = 100 * 1024 * 1024
DEFAULT_UPLOAD_CHUNK_BYTES = 1024 * 1024


def validate_desktop_token(token: str | None) -> str | None:
    """Validate an optional desktop launch token without exposing its value."""
    if token is None:
        return None
    if not isinstance(token, str):
        raise TypeError("desktop_token must be a string or None")
    stripped = token.strip()
    if not stripped:
        raise ValueError("desktop token cannot be empty or whitespace")
    if len(stripped.encode("utf-8")) < MIN_DESKTOP_TOKEN_BYTES:
        raise ValueError(f"desktop token must be at least {MIN_DESKTOP_TOKEN_BYTES} UTF-8 bytes")
    return stripped


def resolve_data_dir(raw_path: str | None = None) -> Path:
    """Resolve the writable application data root.

    Uses CLOUDLOG_DATA_DIR when provided (resolving relative paths against the
    current working directory) and preserves repository-local backend/data for
    browser development when unset.
    """
    value = raw_path if raw_path is not None else os.getenv("CLOUDLOG_DATA_DIR")
    if value is not None and value.strip():
        return Path(value.strip()).expanduser().resolve()
    return (ROOT_DIR / "backend" / "data").resolve()


def resolve_alembic_paths(
    *,
    ini_override: str | None = None,
    script_override: str | None = None,
) -> tuple[Path, Path]:
    """Resolve Alembic configuration and script directory independently of CWD."""
    raw_ini = ini_override if ini_override is not None else os.getenv("CLOUDLOG_ALEMBIC_INI")
    raw_scripts = (
        script_override
        if script_override is not None
        else os.getenv("CLOUDLOG_ALEMBIC_SCRIPT_LOCATION")
    )
    ini_path = (
        Path(raw_ini.strip()).expanduser().resolve()
        if raw_ini and raw_ini.strip()
        else (BACKEND_DIR / "alembic.ini").resolve()
    )
    script_path = (
        Path(raw_scripts.strip()).expanduser().resolve()
        if raw_scripts and raw_scripts.strip()
        else (PACKAGE_DIR / "alembic").resolve()
    )
    return ini_path, script_path


@dataclass(frozen=True, slots=True)
class AppSettings:
    data_dir: Path
    upload_dir: Path
    database_url: str
    alembic_ini_path: Path
    alembic_script_location: Path
    desktop_token: str | None
    max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES
    upload_chunk_bytes: int = DEFAULT_UPLOAD_CHUNK_BYTES


def load_settings() -> AppSettings:
    """Load centralized settings from the current environment."""
    data_dir = resolve_data_dir()
    upload_dir = data_dir / "uploads"
    db_url = os.getenv("CLOUDLOG_DATABASE_URL")
    if not db_url or not db_url.strip():
        db_url = f"sqlite:///{(data_dir / 'cloudlog_lens.db').as_posix()}"
    alembic_ini, alembic_scripts = resolve_alembic_paths()
    raw_token = os.getenv("CLOUDLOG_DESKTOP_TOKEN")
    desktop_token = validate_desktop_token(raw_token) if raw_token is not None else None
    raw_max_upload = os.getenv("CLOUDLOG_MAX_UPLOAD_BYTES")
    max_upload = int(raw_max_upload) if raw_max_upload is not None else DEFAULT_MAX_UPLOAD_BYTES
    if max_upload < 1:
        raise ValueError("CLOUDLOG_MAX_UPLOAD_BYTES must be a positive integer")
    return AppSettings(
        data_dir=data_dir,
        upload_dir=upload_dir,
        database_url=db_url,
        alembic_ini_path=alembic_ini,
        alembic_script_location=alembic_scripts,
        desktop_token=desktop_token,
        max_upload_bytes=max_upload,
    )


_SETTINGS = load_settings()
DATA_DIR = _SETTINGS.data_dir
UPLOAD_DIR = _SETTINGS.upload_dir
DATABASE_URL = _SETTINGS.database_url
ALEMBIC_INI_PATH = _SETTINGS.alembic_ini_path
ALEMBIC_SCRIPT_LOCATION = _SETTINGS.alembic_script_location
DESKTOP_TOKEN = _SETTINGS.desktop_token
MAX_UPLOAD_BYTES = _SETTINGS.max_upload_bytes
UPLOAD_CHUNK_BYTES = _SETTINGS.upload_chunk_bytes
