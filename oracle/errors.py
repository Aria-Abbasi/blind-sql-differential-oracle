"""Typed errors shared by the oracle core, the control plane and the CLI."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any


class OracleError(Exception):
    """Base class for every error this project raises on purpose.

    Each subclass carries a stable machine readable code and the HTTP status the control
    plane should use when the error escapes a request handler.
    """

    code: str = "oracle_error"
    http_status: int = 400

    def __init__(self, message: str, *, details: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, Any] = dict(details or {})

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"code": self.code, "message": self.message}
        if self.details:
            payload["details"] = self.details
        return payload

    def __repr__(self) -> str:  # pragma: no cover - debugging helper
        return f"{type(self).__name__}({self.message!r})"


class InvalidRequest(OracleError):
    """A caller supplied value that cannot be turned into a safe probe."""

    code = "invalid_request"
    http_status = 422


class PlanError(OracleError):
    """The probe plan cannot be built from the requested templates or encodings."""

    code = "plan_error"
    http_status = 400


class TargetError(OracleError):
    """The target could not be reached, or answered in a way that breaks measurement."""

    code = "target_error"
    http_status = 502


class StoreError(OracleError):
    """Persistence failed; the scan state cannot be trusted."""

    code = "store_error"
    http_status = 500


class SandboxError(OracleError):
    """The bundled vulnerable target could not be started or stopped."""

    code = "sandbox_error"
    http_status = 409


class NotFound(OracleError):
    """The requested scan or report does not exist."""

    code = "not_found"
    http_status = 404
