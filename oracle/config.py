"""Environment driven configuration for every entry point of the project."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

TRUE_VALUES = {"1", "true", "yes", "on"}
FALSE_VALUES = {"0", "false", "no", "off", ""}


def _text(env: Mapping[str, str], key: str, default: str) -> str:
    value = env.get(key)
    if value is None:
        return default
    return value.strip()


def _number(env: Mapping[str, str], key: str, default: float) -> float:
    raw = env.get(key)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError as exc:
        raise ValueError(f"{key} must be a number, got {raw!r}") from exc


def _integer(env: Mapping[str, str], key: str, default: int) -> int:
    raw = env.get(key)
    if raw is None or raw.strip() == "":
        return default
    try:
        return int(raw, 10)
    except ValueError as exc:
        raise ValueError(f"{key} must be an integer, got {raw!r}") from exc


def _boolean(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = env.get(key)
    if raw is None:
        return default
    lowered = raw.strip().lower()
    if lowered in TRUE_VALUES:
        return True
    if lowered in FALSE_VALUES:
        return False
    raise ValueError(f"{key} must be one of {sorted(TRUE_VALUES | FALSE_VALUES)}, got {raw!r}")


def _origins(env: Mapping[str, str], key: str, default: str) -> tuple[str, ...]:
    raw = _text(env, key, default)
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def load_env_file(path: str | os.PathLike[str] = ".env") -> dict[str, str]:
    """Parse a dotenv style file into a mapping without mutating the environment."""
    values: dict[str, str] = {}
    file_path = Path(path)
    if not file_path.is_file():
        return values
    for raw_line in file_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].lstrip()
        key, separator, value = line.partition("=")
        key = key.strip()
        if not separator or not key or not key.replace("_", "").isalnum():
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        values[key] = value
    return values


def apply_env_file(path: str | os.PathLike[str] = ".env") -> dict[str, str]:
    """Load a dotenv file while keeping variables that are already exported."""
    loaded = load_env_file(path)
    for key, value in loaded.items():
        os.environ.setdefault(key, value)
    return loaded


@dataclass(frozen=True)
class Settings:
    """Resolved configuration. Every field maps to one environment variable."""

    db_path: str = "var/oracle.sqlite3"
    host: str = "127.0.0.1"
    port: int = 8080
    log_level: str = "INFO"
    log_format: str = "text"
    cors_origins: tuple[str, ...] = field(
        default_factory=lambda: ("http://127.0.0.1:5173", "http://localhost:5173")
    )
    allow_sandbox: bool = False
    request_timeout_s: float = 5.0
    max_retries: int = 2
    concurrency: int = 4
    inter_request_delay_ms: float = 0.0
    user_agent: str = "blind-sql-differential-oracle/1.0"
    sandbox_db_path: str = "var/sandbox.sqlite3"
    sandbox_host: str = "127.0.0.1"
    sandbox_port: int = 8099
    sandbox_delay_ms: float = 60.0
    sandbox_base_delay_ms: float = 12.0
    sandbox_seed: int = 20230214

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> Settings:
        if env is None:
            apply_env_file(os.environ.get("ORACLE_ENV_FILE", ".env"))
            source = os.environ
        else:
            source = env
        settings = cls(
            db_path=_text(source, "ORACLE_DB_PATH", cls.db_path),
            host=_text(source, "ORACLE_HOST", cls.host),
            port=_integer(source, "ORACLE_PORT", cls.port),
            log_level=_text(source, "ORACLE_LOG_LEVEL", cls.log_level).upper(),
            log_format=_text(source, "ORACLE_LOG_FORMAT", cls.log_format).lower(),
            cors_origins=_origins(
                source,
                "ORACLE_CORS_ORIGINS",
                "http://127.0.0.1:5173,http://localhost:5173",
            ),
            allow_sandbox=_boolean(source, "ALLOW_SANDBOX", cls.allow_sandbox),
            request_timeout_s=_number(source, "ORACLE_REQUEST_TIMEOUT_S", cls.request_timeout_s),
            max_retries=_integer(source, "ORACLE_MAX_RETRIES", cls.max_retries),
            concurrency=_integer(source, "ORACLE_CONCURRENCY", cls.concurrency),
            inter_request_delay_ms=_number(
                source, "ORACLE_INTER_REQUEST_DELAY_MS", cls.inter_request_delay_ms
            ),
            user_agent=_text(source, "ORACLE_USER_AGENT", cls.user_agent),
            sandbox_db_path=_text(source, "SANDBOX_DB_PATH", cls.sandbox_db_path),
            sandbox_host=_text(source, "SANDBOX_HOST", cls.sandbox_host),
            sandbox_port=_integer(source, "SANDBOX_PORT", cls.sandbox_port),
            sandbox_delay_ms=_number(source, "SANDBOX_DELAY_MS", cls.sandbox_delay_ms),
            sandbox_base_delay_ms=_number(
                source, "SANDBOX_BASE_DELAY_MS", cls.sandbox_base_delay_ms
            ),
            sandbox_seed=_integer(source, "SANDBOX_SEED", cls.sandbox_seed),
        )
        settings.validate()
        return settings

    def validate(self) -> None:
        if not 0 < self.port < 65536:
            raise ValueError("ORACLE_PORT must be between 1 and 65535")
        if not 0 < self.sandbox_port < 65536:
            raise ValueError("SANDBOX_PORT must be between 1 and 65535")
        if self.request_timeout_s <= 0:
            raise ValueError("ORACLE_REQUEST_TIMEOUT_S must be positive")
        if not 0 <= self.max_retries <= 5:
            raise ValueError("ORACLE_MAX_RETRIES must be between 0 and 5")
        if not 1 <= self.concurrency <= 32:
            raise ValueError("ORACLE_CONCURRENCY must be between 1 and 32")
        if self.inter_request_delay_ms < 0:
            raise ValueError("ORACLE_INTER_REQUEST_DELAY_MS must be non negative")
        if self.log_format not in {"json", "text"}:
            raise ValueError("ORACLE_LOG_FORMAT must be 'json' or 'text'")
        if not self.db_path.strip():
            raise ValueError("ORACLE_DB_PATH must not be empty")
