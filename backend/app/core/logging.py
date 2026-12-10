"""Structured logging with secret scrubbing and correlation IDs."""

from __future__ import annotations

import logging
import sys
from collections.abc import MutableMapping
from contextvars import ContextVar
from typing import Any

import structlog

request_id_var: ContextVar[str] = ContextVar("request_id", default="")
correlation_id_var: ContextVar[str] = ContextVar("correlation_id", default="")

SENSITIVE_LOG_KEYS = (
    "password",
    "secret",
    "token",
    "authorization",
    "cookie",
    "secretaccesskey",
    "sessiontoken",
    "csrf",
)


def _scrub_value(key: str, value: Any) -> Any:
    lowered = key.lower().replace("_", "").replace("-", "")
    if any(marker in lowered for marker in SENSITIVE_LOG_KEYS):
        return "[REDACTED]"
    if isinstance(value, dict):
        return {str(k): _scrub_value(str(k), v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub_value(key, item) for item in value]
    return value


def scrub_sensitive_processor(
    _logger: Any, _method_name: str, event_dict: MutableMapping[str, Any]
) -> dict[str, Any]:
    sanitized: dict[str, Any] = {}
    for key, value in event_dict.items():
        if key in ("event", "level", "timestamp", "logger"):
            sanitized[key] = value
        else:
            sanitized[key] = _scrub_value(str(key), value)
    req_id = request_id_var.get()
    corr_id = correlation_id_var.get()
    if req_id:
        sanitized.setdefault("request_id", req_id)
    if corr_id:
        sanitized.setdefault("correlation_id", corr_id)
    return sanitized


def configure_logging(log_level: str = "INFO") -> None:
    level = getattr(logging, log_level.upper(), logging.INFO)
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=level,
    )
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            scrub_sensitive_processor,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(),
        cache_logger_on_first_use=True,
    )


def get_logger(name: str) -> structlog.stdlib.BoundLogger:
    return structlog.get_logger(name)
