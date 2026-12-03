"""Application-owned database engine."""

from app.core.config import DATA_DIR, DATABASE_URL
from app.core.database import build_engine

DATA_DIR.mkdir(parents=True, exist_ok=True)
engine = build_engine(DATABASE_URL)
