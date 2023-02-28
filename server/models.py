"""Validated request and response models for the control plane."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from oracle.errors import InvalidRequest
from oracle.probe_plan import DEFAULT_TEMPLATES, ENCODINGS, MAX_PAYLOAD_LENGTH
from oracle.runner import validate_param_name, validate_target_url

MAX_HEADERS = 16
MAX_HEADER_LENGTH = 1024


class ScanRequest(BaseModel):
    """Everything the caller can control about one scan."""

    model_config = ConfigDict(extra="forbid")

    target_url: str
    payloads: list[str] | None = None
    templates: list[str] | None = None
    encodings: list[str] | None = None
    mode: Literal["timing", "boolean", "both"] = "timing"
    samples: int = Field(default=40, ge=6, le=200)
    alpha: float = Field(default=0.001, gt=0, lt=1)
    min_effect_ms: float = Field(default=2.0, ge=0, le=5000)
    param: str = Field(default="q", min_length=1, max_length=64)
    method: Literal["GET", "POST"] = "GET"
    baseline_value: str = Field(default="zzz", min_length=1, max_length=200)
    max_payloads: int = Field(default=8, ge=2, le=64)
    headers: dict[str, str] = Field(default_factory=dict)
    inter_request_delay_ms: float = Field(default=0.0, ge=0, le=5000)
    concurrency: int = Field(default=4, ge=1, le=16)

    @field_validator("target_url")
    @classmethod
    def _check_target(cls, value: str) -> str:
        try:
            return validate_target_url(value)
        except InvalidRequest as exc:
            raise ValueError(exc.message) from exc

    @field_validator("param")
    @classmethod
    def _check_param(cls, value: str) -> str:
        try:
            return validate_param_name(value)
        except InvalidRequest as exc:
            raise ValueError(exc.message) from exc

    @field_validator("payloads")
    @classmethod
    def _check_payloads(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        if not value:
            raise ValueError("payloads must contain at least one entry when it is provided")
        if len(value) > 64:
            raise ValueError("payloads must contain at most 64 entries")
        for index, payload in enumerate(value):
            if not isinstance(payload, str) or not payload.strip():
                raise ValueError(f"payload at index {index} must be a non empty string")
            if len(payload) > MAX_PAYLOAD_LENGTH:
                raise ValueError(
                    f"payload at index {index} must be at most {MAX_PAYLOAD_LENGTH} characters"
                )
            if any(char in payload for char in ("\x00", "\n", "\r")):
                raise ValueError(f"payload at index {index} must not contain control characters")
        return value

    @field_validator("templates")
    @classmethod
    def _check_templates(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        unknown = [name for name in value if name not in DEFAULT_TEMPLATES]
        if unknown:
            raise ValueError(
                f"unknown templates {unknown}; valid names are {sorted(DEFAULT_TEMPLATES)}"
            )
        return value

    @field_validator("encodings")
    @classmethod
    def _check_encodings(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        unknown = [name for name in value if name not in ENCODINGS]
        if unknown:
            raise ValueError(f"unknown encodings {unknown}; valid names are {list(ENCODINGS)}")
        return value

    @field_validator("headers")
    @classmethod
    def _check_headers(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > MAX_HEADERS:
            raise ValueError(f"at most {MAX_HEADERS} custom headers are allowed")
        for name, header_value in value.items():
            if not name or len(name) > 128 or len(header_value) > MAX_HEADER_LENGTH:
                raise ValueError("header names and values must be short and non empty")
            if any(char in name + header_value for char in ("\r", "\n", "\x00")):
                raise ValueError("headers must not contain control characters")
            if name.lower() in {"host", "content-length"}:
                raise ValueError(f"the {name} header cannot be overridden")
        return value


class ScanCreated(BaseModel):
    """Returned by POST /api/scans."""

    scan_id: str
    status: str
    target_url: str
    mode: str
    payload_count: int
    fingerprint: str


class ScanProgress(BaseModel):
    done: int
    total: int
    percent: float


class ScanStatus(BaseModel):
    """One row of the scan list and the header of the scan detail."""

    id: str
    status: str
    target_url: str
    mode: str
    created_at: str
    updated_at: str
    progress: ScanProgress
    error: str | None = None
    has_report: bool = False
    summary: dict[str, Any] | None = None


class ScanDetail(ScanStatus):
    """Scan status plus the finished report, when there is one."""

    report: dict[str, Any] | None = None


class ScanListResponse(BaseModel):
    items: list[ScanStatus]
    total: int
    limit: int
    offset: int


class CurvePointModel(BaseModel):
    n: int
    p_value: float
    t_stat: float
    effect_ms: float
    ci_low: float
    ci_high: float


class DistributionPayload(BaseModel):
    probe_id: str
    payload: str = ""
    truth: bool = True
    verdict: str = ""
    baseline: list[float]
    probe: list[float]
    curve: list[CurvePointModel]


class DistributionsResponse(BaseModel):
    scan_id: str
    alpha_adjusted: float
    payloads: list[DistributionPayload]


class SandboxStatus(BaseModel):
    allow_sandbox: bool
    running: bool
    url: str | None = None
    port: int | None = None
    delay_ms: float | None = None
    base_delay_ms: float | None = None


class TemplateCatalogue(BaseModel):
    templates: list[dict[str, str]]
    encodings: list[dict[str, str]]
    defaults: dict[str, Any]


class HealthResponse(BaseModel):
    status: str
    version: str
    allow_sandbox: bool
    sandbox_running: bool


class ErrorBody(BaseModel):
    code: str
    message: str
    details: dict[str, Any] | None = None


class ErrorResponse(BaseModel):
    error: ErrorBody
