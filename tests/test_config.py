"""Configuration and environment documentation consistency."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from oracle.config import Settings, load_env_file

ENV_EXAMPLE = Path(__file__).resolve().parent.parent / ".env.example"


def test_defaults_match_the_documented_values() -> None:
    settings = Settings.from_env({})
    assert settings.db_path == "var/oracle.sqlite3"
    assert settings.port == 8080
    assert settings.allow_sandbox is False
    assert settings.log_format == "text"
    assert settings.sandbox_delay_ms == 60.0
    assert settings.sandbox_base_delay_ms == 12.0
    assert settings.concurrency == 4


def test_environment_overrides_are_applied() -> None:
    settings = Settings.from_env(
        {
            "ORACLE_DB_PATH": "/tmp/oracle.sqlite3",
            "ORACLE_PORT": "9099",
            "ALLOW_SANDBOX": "1",
            "ORACLE_LOG_FORMAT": "JSON",
            "ORACLE_CORS_ORIGINS": "http://a.test, http://b.test",
            "ORACLE_REQUEST_TIMEOUT_S": "2.5",
            "ORACLE_CONCURRENCY": "8",
            "SANDBOX_SEED": "7",
        }
    )
    assert settings.db_path == "/tmp/oracle.sqlite3"
    assert settings.port == 9099
    assert settings.allow_sandbox is True
    assert settings.log_format == "json"
    assert settings.cors_origins == ("http://a.test", "http://b.test")
    assert settings.request_timeout_s == 2.5
    assert settings.concurrency == 8
    assert settings.sandbox_seed == 7


@pytest.mark.parametrize(
    ("env", "message"),
    [
        ({"ORACLE_PORT": "0"}, "ORACLE_PORT"),
        ({"ORACLE_PORT": "not-a-number"}, "ORACLE_PORT"),
        ({"ALLOW_SANDBOX": "maybe"}, "ALLOW_SANDBOX"),
        ({"ORACLE_LOG_FORMAT": "xml"}, "ORACLE_LOG_FORMAT"),
        ({"ORACLE_CONCURRENCY": "99"}, "ORACLE_CONCURRENCY"),
        ({"ORACLE_REQUEST_TIMEOUT_S": "0"}, "ORACLE_REQUEST_TIMEOUT_S"),
        ({"SANDBOX_PORT": "70000"}, "SANDBOX_PORT"),
    ],
)
def test_invalid_environment_values_are_rejected(env, message) -> None:
    with pytest.raises(ValueError) as excinfo:
        Settings.from_env(env)
    assert message in str(excinfo.value)


def test_env_file_parser_handles_comments_quotes_and_export(tmp_path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# rotation notice\n"
        "\n"
        "ALLOW_SANDBOX=1\n"
        'export ORACLE_USER_AGENT="console-probe/2.0"\n'
        "SANDBOX_DELAY_MS='45'\n"
        "this line has no separator\n",
        encoding="utf-8",
    )
    parsed = load_env_file(env_file)
    assert parsed["ALLOW_SANDBOX"] == "1"
    assert parsed["ORACLE_USER_AGENT"] == "console-probe/2.0"
    assert parsed["SANDBOX_DELAY_MS"] == "45"
    assert len(parsed) == 3


def test_from_env_reads_dotenv_when_no_mapping_is_given(tmp_path, monkeypatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("ALLOW_SANDBOX=1\nORACLE_PORT=8123\n", encoding="utf-8")
    for name in ("ALLOW_SANDBOX", "ORACLE_PORT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ORACLE_ENV_FILE", str(env_file))
    settings = Settings.from_env()
    assert settings.allow_sandbox is True
    assert settings.port == 8123


def test_env_example_documents_every_setting() -> None:
    text = ENV_EXAMPLE.read_text(encoding="utf-8")
    documented = {
        line.split("=", 1)[0].strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    assert documented == {
        "ORACLE_DB_PATH",
        "ORACLE_HOST",
        "ORACLE_PORT",
        "ORACLE_LOG_LEVEL",
        "ORACLE_LOG_FORMAT",
        "ORACLE_CORS_ORIGINS",
        "ALLOW_SANDBOX",
        "ORACLE_REQUEST_TIMEOUT_S",
        "ORACLE_MAX_RETRIES",
        "ORACLE_CONCURRENCY",
        "ORACLE_INTER_REQUEST_DELAY_MS",
        "ORACLE_USER_AGENT",
        "SANDBOX_DB_PATH",
        "SANDBOX_HOST",
        "SANDBOX_PORT",
        "SANDBOX_DELAY_MS",
        "SANDBOX_BASE_DELAY_MS",
        "SANDBOX_SEED",
    }
    for name in documented:
        assert re.search(rf"^{name}=", text, flags=re.MULTILINE)
