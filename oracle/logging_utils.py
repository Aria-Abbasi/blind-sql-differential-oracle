"""Structured logging helpers: one JSON object per record, no secrets in the output."""

from __future__ import annotations

import json
import logging
import sys
from datetime import UTC, datetime
from typing import Any, TextIO
from urllib.parse import urlsplit, urlunsplit

_STANDARD_ATTRS = {
    "args", "asctime", "created", "exc_info", "exc_text", "filename", "funcName", "levelname",
    "levelno", "lineno", "module", "msecs", "message", "msg", "name", "pathname", "process",
    "processName", "relativeCreated", "stack_info", "thread", "threadName", "taskName",
}


# Only these header values are ever written to storage; every other header keeps its name with a
# redacted value. The list is an allowlist on purpose: a deny list of credential names always loses
# to the next vendor prefix an attacker invents (X-Auth, Api-Key, X-Amz-Security-Token, ...).
SAFE_HEADER_NAMES = frozenset(
    {
        "accept",
        "accept-encoding",
        "accept-language",
        "content-type",
        "user-agent",
        "x-correlation-id",
        "x-request-id",
        "x-trace-id",
    }
)

REDACTED = "[redacted]"


def redact_headers(headers: dict[str, str] | None) -> dict[str, str]:
    """Reduce headers to the allowlisted set before anything is stored or logged."""
    if not headers:
        return {}
    return {
        name: value if name.lower() in SAFE_HEADER_NAMES else REDACTED
        for name, value in headers.items()
    }


def redact_url(url: str) -> str:
    """Return a log safe rendering of a URL: no credentials, no query string."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<unparsable-url>"
    host = parts.hostname or ""
    if parts.port:
        host = f"{host}:{parts.port}"
    return urlunsplit((parts.scheme, host, parts.path or "/", "", ""))


class JsonFormatter(logging.Formatter):
    """Render a log record as a single JSON object."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        context = getattr(record, "context", None)
        if isinstance(context, dict):
            for key, value in context.items():
                if key not in payload:
                    payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, sort_keys=False)


class TextFormatter(logging.Formatter):
    """Render a log record as timestamp, level, logger, message and key=value pairs."""

    def format(self, record: logging.LogRecord) -> str:
        stamp = datetime.fromtimestamp(record.created, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        parts = [stamp, record.levelname, record.name, record.getMessage()]
        context = getattr(record, "context", None)
        if isinstance(context, dict):
            for key, value in context.items():
                parts.append(f"{key}={value}")
        line = " ".join(parts)
        if record.exc_info:
            line = f"{line}\n{self.formatException(record.exc_info)}"
        return line


def configure_logging(
    level: str = "INFO",
    fmt: str = "text",
    *,
    stream: TextIO | None = None,
) -> None:
    """Install a single root handler. Safe to call more than once."""
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(JsonFormatter() if fmt == "json" else TextFormatter())
    root = logging.getLogger()
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    # The HTTP client logs every request at INFO, which would drown the structured events.
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def log_event(
    logger: logging.Logger, event: str, /, level: int = logging.INFO, **fields: Any
) -> None:
    """Emit an event together with structured fields as record context."""
    logger.log(level, event, extra={"context": fields})
