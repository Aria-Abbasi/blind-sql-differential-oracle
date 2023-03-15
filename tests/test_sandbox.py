"""The vulnerable target: predicate evaluator, endpoints and deterministic seeding."""

from __future__ import annotations

import asyncio
import re
import sqlite3
from pathlib import Path

import httpx
import pytest

from sandbox.sql_evaluator import (
    ExpressionError,
    evaluate_expression,
    evaluate_probe,
    evaluate_user_probe,
    extract_predicate,
)
from sandbox.vuln_app import create_app, seed_database

SANDBOX_DELAY_MS = 40.0


def _get(app, path: str, **params) -> httpx.Response:
    async def scenario() -> httpx.Response:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(
            transport=transport, base_url="http://sandbox", timeout=15.0
        ) as client:
            return await client.get(path, params=params)

    return asyncio.run(scenario())


@pytest.mark.parametrize(
    ("expression", "expected"),
    [
        ("1=1", True),
        ("1=2", False),
        ("'a'='a'", True),
        ("'a'='b'", False),
        ("1=1 AND 1=2", False),
        ("1=1 OR 1=2", True),
        ("NOT 1=1", False),
        ("(1=1) AND 2>1", True),
        ("9>=9", True),
        ("9<9", False),
        ("1=0 AND 1=1 OR 1=1", True),
    ],
)
def test_expression_evaluator_matches_sql_semantics(expression: str, expected: bool) -> None:
    assert evaluate_expression(expression) is expected


def test_expression_evaluator_rejects_garbage() -> None:
    with pytest.raises(ExpressionError):
        evaluate_expression("1=1 garbage")
    with pytest.raises(ExpressionError):
        evaluate_expression("")
    with pytest.raises(ExpressionError):
        evaluate_expression("(1=1")


def test_probe_classification_and_extraction() -> None:
    true_probe = evaluate_probe("' AND 1=1 -- ")
    assert true_probe.truth is True
    assert true_probe.rule == "boolean_true"
    assert true_probe.predicate == "1=1"

    false_probe = evaluate_probe("'/**/OR/**/1=2/**/--/**/")
    assert false_probe.truth is False
    assert false_probe.rule == "boolean_false"

    encoded = evaluate_probe("%27%20OR%201%3D1%20--%20")
    assert encoded.truth is True

    assert evaluate_probe("alice").rule == "not_an_injection"
    assert evaluate_probe("alice").truth is None
    assert evaluate_probe("   ").rule == "empty"
    assert evaluate_probe("' !!! -- ").rule == "unparsable"
    assert extract_predicate("' AND 1=1 -- ") == "1=1"
    assert extract_predicate("no markers here") is None


def test_user_probe_splits_id_and_predicate() -> None:
    assert evaluate_user_probe("1") == (1, None, "plain")
    assert evaluate_user_probe("1 AND 1=1 -- ") == (1, True, "boolean")
    assert evaluate_user_probe("2 AND 1=2 -- ") == (2, False, "boolean")
    assert evaluate_user_probe("abc") == (None, None, "unparsable")
    assert evaluate_user_probe("1 AND 1==1 -- ") == (1, None, "unparsable")


def test_search_sleeps_and_returns_every_row_on_a_true_predicate(sandbox_app) -> None:
    response = _get(sandbox_app, "/search", q="' OR 1=1 -- ")
    assert response.status_code == 200
    assert float(response.headers["X-Sandbox-Delay-Ms"]) == SANDBOX_DELAY_MS
    assert response.headers["X-Sandbox-Profile"] == "vulnerable-by-design"
    assert response.text.count("<tr>") == 51
    assert "results: 50" in response.text


def test_search_returns_no_rows_on_a_false_predicate(sandbox_app) -> None:
    response = _get(sandbox_app, "/search", q="' OR 1=2 -- ")
    assert response.status_code == 200
    assert float(response.headers["X-Sandbox-Delay-Ms"]) == 0.0
    assert "results: 0" in response.text
    assert "No rows matched" in response.text


def test_search_falls_back_to_a_parameterised_like_query(sandbox_app) -> None:
    response = _get(sandbox_app, "/search", q="ada")
    assert response.status_code == 200
    matched = int(re.search(r"results: (\d+)", response.text).group(1))
    assert 0 < matched < 50
    # A bare wildcard must be escaped, otherwise it would match every row.
    percent = _get(sandbox_app, "/search", q="%")
    assert percent.status_code == 200
    assert "results: 0" in percent.text


def test_search_rejects_oversized_queries(sandbox_app) -> None:
    response = _get(sandbox_app, "/search", q="x" * 600)
    assert response.status_code == 400


def test_user_endpoint_answers_only_when_the_predicate_is_true(sandbox_app) -> None:
    admin = _get(sandbox_app, "/user", id="1")
    assert admin.status_code == 200
    body = admin.json()
    assert body["role"] == "admin"
    assert body["permissions"] == ["read", "write", "delete", "admin"]

    true_predicate = _get(sandbox_app, "/user", id="1 AND 1=1 -- ")
    assert true_predicate.status_code == 200
    assert true_predicate.json()["id"] == 1

    false_predicate = _get(sandbox_app, "/user", id="1 AND 1=2 -- ")
    assert false_predicate.status_code == 404
    assert false_predicate.json()["error"] == "no such user"

    assert _get(sandbox_app, "/user", id="999").status_code == 404


def test_healthz_reports_the_seeded_fixtures(sandbox_app) -> None:
    response = _get(sandbox_app, "/healthz")
    assert response.status_code == 200
    body = response.json()
    assert body["users"] == 50
    assert body["secrets"] == 3
    assert body["vulnerable"] is True


def test_seeding_is_idempotent(tmp_path: Path) -> None:
    db_path = tmp_path / "seeded.sqlite3"
    first = seed_database(db_path, seed=7)
    second = seed_database(db_path, seed=7)
    assert first == second == {"users": 50, "secrets": 3}
    with sqlite3.connect(db_path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 50
        roles = connection.execute("SELECT role FROM users WHERE id = 1").fetchone()[0]
        assert roles == "admin"


def test_parallel_seeds_produce_the_same_fixture(tmp_path: Path) -> None:
    first = tmp_path / "a.sqlite3"
    second = tmp_path / "b.sqlite3"
    seed_database(first, seed=99)
    seed_database(second, seed=99)
    with sqlite3.connect(first) as left, sqlite3.connect(second) as right:
        assert left.execute("SELECT name FROM users ORDER BY id").fetchall() == right.execute(
            "SELECT name FROM users ORDER BY id"
        ).fetchall()


def test_create_app_rejects_negative_delays(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        create_app(db_path=tmp_path / "x.sqlite3", delay_ms=-1.0)
