"""CloudSentinel FastAPI Application Entrypoint."""

from __future__ import annotations

import time
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1 import auth, events, findings, ingestion, intelligence, workspaces
from app.core.config import get_settings
from app.core.database import Base, get_engine, get_session_factory
from app.core.logging import (
    configure_logging,
    correlation_id_var,
    get_logger,
    request_id_var,
)
from app.repositories.audit import ensure_system_roles
from app.workers.seed import seed_development_demo

logger = get_logger("cloudsentinel.api")


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    configure_logging(settings.log_level)
    engine = get_engine()
    # Ensure schema exists if launched directly before running Alembic CLI
    Base.metadata.create_all(bind=engine)
    with get_session_factory()() as db:
        ensure_system_roles(db)
        if settings.seed_demo_on_startup and settings.environment != "production":
            seed_development_demo(db, load_sample_telemetry=True)
    logger.info(
        "cloudsentinel_started",
        environment=settings.environment,
        version=settings.app_version,
    )
    yield
    logger.info("cloudsentinel_shutdown")


def create_app() -> FastAPI:
    settings = get_settings()

    application = FastAPI(
        title="CloudSentinel Enterprise Security API",
        description=(
            "Enterprise Cloud Identity Threat Detection, OCSF Normalization, "
            "Deterministic Detection Engine & Attack-Path Intelligence API."
        ),
        version=settings.app_version,
        openapi_url="/api/v1/openapi.json",
        docs_url="/api/v1/docs",
        redoc_url="/api/v1/redoc",
        lifespan=lifespan,
    )

    origin_regex = (
        r"^https://[a-zA-Z0-9-]+\.e2b\.app$"
        if settings.allow_e2b_preview_origins
        else None
    )
    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_origin_regex=origin_regex,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "X-CSRF-Token", "X-Workspace-ID", "X-Correlation-ID"],
    )

    @application.middleware("http")
    async def security_and_observability_middleware(
        request: Request, call_next: Callable[[Request], Any]
    ) -> Response:
        req_id = str(uuid.uuid4())
        corr_id = (request.headers.get("X-Correlation-ID") or req_id)[:64]
        tok_req = request_id_var.set(req_id)
        tok_corr = correlation_id_var.set(corr_id)
        start = time.perf_counter()

        try:
            response: Response = await call_next(request)
        finally:
            request_id_var.reset(tok_req)
            correlation_id_var.reset(tok_corr)

        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)

        response.headers["X-Request-ID"] = req_id
        response.headers["X-Correlation-ID"] = corr_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        # Static API responses (JSON/CSV) carry a strict policy; the Next.js console owns
        # its own document-level CSP and framing directives.
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; object-src 'none'"
        )
        response.headers["Cache-Control"] = "no-store"
        if settings.environment == "production":
            response.headers["Strict-Transport-Security"] = (
                "max-age=63072000; includeSubDomains"
            )
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; frame-ancestors 'none'; object-src 'none'"
            )

        logger.info(
            "http_request",
            method=request.method,
            path=request.url.path,
            status_code=response.status_code,
            duration_ms=elapsed_ms,
        )
        return response

    @application.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        if isinstance(exc.detail, dict):
            payload = {"error": exc.detail}
        else:
            payload = {"error": {"code": "http_error", "message": str(exc.detail)}}
        return JSONResponse(
            status_code=exc.status_code,
            content=payload,
            headers=exc.headers,
        )

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        sanitized_errors = [
            {
                "loc": [str(part) for part in err.get("loc", ())],
                "msg": err.get("msg", "Invalid input"),
                "type": err.get("type", "validation_error"),
            }
            for err in exc.errors()
        ]
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "error": {
                    "code": "validation_error",
                    "message": "Request validation failed.",
                    "details": sanitized_errors,
                }
            },
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        logger.error(
            "unhandled_server_error",
            path=request.url.path,
            exc_type=type(exc).__name__,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": {
                    "code": "internal_server_error",
                    "message": "An unexpected internal error occurred. Reference X-Request-ID in logs.",
                }
            },
        )

    api_prefix = "/api/v1"
    application.include_router(auth.router, prefix=api_prefix)
    application.include_router(workspaces.router, prefix=api_prefix)
    application.include_router(ingestion.router, prefix=api_prefix)
    application.include_router(events.router, prefix=api_prefix)
    application.include_router(findings.router, prefix=api_prefix)
    application.include_router(intelligence.router, prefix=api_prefix)

    return application


app = create_app()
