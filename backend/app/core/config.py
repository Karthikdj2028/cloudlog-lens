"""Local application configuration."""

from __future__ import annotations

import os
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[3]
DATA_DIR = Path(os.getenv("CLOUDLOG_DATA_DIR", str(ROOT_DIR / "backend" / "data")))
UPLOAD_DIR = DATA_DIR / "uploads"
FRONTEND_DIST_DIR = Path(os.getenv("CLOUDLOG_FRONTEND_DIST", str(ROOT_DIR / "frontend" / "dist")))
DATABASE_URL = os.getenv(
    "CLOUDLOG_DATABASE_URL",
    f"sqlite:///{(DATA_DIR / 'cloudlog_lens.db').as_posix()}",
)
MAX_UPLOAD_BYTES = int(os.getenv("CLOUDLOG_MAX_UPLOAD_BYTES", str(100 * 1024 * 1024)))
UPLOAD_CHUNK_BYTES = 1024 * 1024
