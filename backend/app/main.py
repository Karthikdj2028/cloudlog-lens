"""CloudLog Lens FastAPI application."""

from __future__ import annotations

import hmac
import os
from contextlib import asynccontextmanager
from logging.config import dictConfig

from alembic import command
from alembic.config import Config
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.routes import router
from app.core.config import (
    ALEMBIC_INI_PATH,
    ALEMBIC_SCRIPT_LOCATION,
    DATA_DIR,
    DATABASE_URL,
    DESKTOP_TOKEN,
    DESKTOP_TOKEN_HEADER,
    UPLOAD_DIR,
    AppSettings,
    validate_desktop_token,
)
from app.core.database import build_engine, build_session_factory
from app.main_state import engine

_UNSET = object()

dictConfig(
    {
        "version": 1,
        "disable_existing_loggers": False,
        "formatters": {"default": {"format": "%(levelname)s %(name)s: %(message)s"}},
        "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "default"}},
        "root": {"handlers": ["console"], "level": "INFO"},
    }
)


def build_alembic_config(settings: AppSettings | None = None) -> Config:
    """Construct an Alembic Config independent of the current working directory."""
    ini_path = settings.alembic_ini_path if settings else ALEMBIC_INI_PATH
    script_location = settings.alembic_script_location if settings else ALEMBIC_SCRIPT_LOCATION
    database_url = settings.database_url if settings else DATABASE_URL

    config = Config(str(ini_path)) if ini_path.is_file() else Config()
    config.set_main_option("script_location", str(script_location))
    config.set_main_option("sqlalchemy.url", database_url)
    config.attributes["cloudlog_url_authoritative"] = True
    return config


@asynccontextmanager
async def lifespan(application: FastAPI):
    app_settings: AppSettings | None = getattr(application.state, "settings", None)
    data_dir = app_settings.data_dir if app_settings else DATA_DIR
    upload_dir = app_settings.upload_dir if app_settings else UPLOAD_DIR
    data_dir.mkdir(parents=True, exist_ok=True)
    upload_dir.mkdir(parents=True, exist_ok=True)
    command.upgrade(build_alembic_config(app_settings), "head")
    yield
    app_engine = getattr(application.state, "engine", engine)
    app_engine.dispose()


_LOOPBACK_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "::1"})


def _is_valid_loopback_host_header(raw_host: str | None) -> bool:
    """Validate an HTTP Host header strictly against loopback hostnames/addresses."""
    if not raw_host:
        return False
    value = raw_host.strip()
    if not value or any(ch.isspace() for ch in value):
        return False
    if value.startswith("["):
        end = value.find("]")
        if end < 0:
            return False
        hostname = value[1:end].lower()
        rest = value[end + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return False
            port = int(rest[1:])
            if not 1 <= port <= 65535:
                return False
    elif ":" in value:
        hostname, port_str = value.split(":", 1)
        if ":" in port_str or not port_str.isdigit():
            return False
        port = int(port_str)
        if not 1 <= port <= 65535:
            return False
        hostname = hostname.lower()
    else:
        hostname = value.lower()
    return hostname in _LOOPBACK_HOSTNAMES


def create_app(
    *,
    desktop_token: str | None | object = _UNSET,
    settings: AppSettings | None = None,
) -> FastAPI:
    """Create the FastAPI application with optional desktop sidecar token auth."""
    if desktop_token is not _UNSET:
        resolved_token = validate_desktop_token(desktop_token)  # type: ignore[arg-type]
    elif settings is not None:
        resolved_token = validate_desktop_token(settings.desktop_token)
    else:
        resolved_token = validate_desktop_token(DESKTOP_TOKEN)

    application = FastAPI(
        title="CloudLog Lens API",
        description="Local-first log analytics and security investigation API",
        version="0.1.0",
        lifespan=lifespan,
    )
    if settings is not None:
        settings.data_dir.mkdir(parents=True, exist_ok=True)
        app_engine = build_engine(settings.database_url)
        application.state.settings = settings
        application.state.engine = app_engine
        application.state.session_factory = build_session_factory(app_engine)
    else:
        application.state.engine = engine
        application.state.session_factory = None

    if resolved_token is not None:
        expected_bytes = resolved_token.encode("utf-8")

        @application.middleware("http")
        async def _require_desktop_token(request: Request, call_next):
            if not _is_valid_loopback_host_header(request.headers.get("host")):
                return JSONResponse(status_code=421, content={"detail": "Invalid Host header"})
            is_health_get = request.method == "GET" and request.url.path == "/api/v1/health"
            if request.method == "OPTIONS" or is_health_get:
                return await call_next(request)
            provided = request.headers.get(DESKTOP_TOKEN_HEADER)
            if not provided or not hmac.compare_digest(provided.encode("utf-8"), expected_bytes):
                return JSONResponse(status_code=401, content={"detail": "Unauthorized"})
            return await call_next(request)

    configured_origins = os.getenv("CLOUDLOG_CORS_ORIGINS", "")
    allowed_origins = [
        origin.strip().rstrip("/")
        for origin in configured_origins.split(",")
        if origin.strip()
    ] or [
        "http://127.0.0.1:5173",
        "http://127.0.0.1:5174",
        "http://localhost:5173",
        "http://localhost:5174",
    ]
    application.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["*"],
    )

    application.include_router(router, prefix="/api/v1")
    return application


app = create_app()
