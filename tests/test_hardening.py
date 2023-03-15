"""Regression tests for the findings raised in the security review."""

from __future__ import annotations

import sqlite3
import time

import httpx

from oracle.boolean_diff import levenshtein, similarity_profile
from oracle.logging_utils import redact_headers


def _scan_body(**overrides):
    body = {
        "target_url": "http://sandbox/search",
        "templates": ["and_true"],
        "encodings": ["raw"],
        "mode": "timing",
        "samples": 6,
        "alpha": 0.001,
        "min_effect_ms": 10.0,
        "max_payloads": 2,
    }
    body.update(overrides)
    return body


def test_redact_headers_masks_credentials_case_insensitively() -> None:
    cleaned = redact_headers(
        {
            "Authorization": "Bearer abc123",
            "COOKIE": "session=deadbeef",
            "X-Api-Key": "k-123",
            "X-Trace-Id": "trace-9",
        }
    )
    assert cleaned["Authorization"] == "[redacted]"
    assert cleaned["COOKIE"] == "[redacted]"
    assert cleaned["X-Api-Key"] == "[redacted]"
    assert cleaned["X-Trace-Id"] == "trace-9"
    assert redact_headers(None) == {}


def test_credentials_never_reach_the_database(control_app, api_call, tmp_path) -> None:
    async def handler(client: httpx.AsyncClient):
        response = await client.post(
            "/api/scans",
            json=_scan_body(
                headers={
                    "Authorization": "Bearer super-secret-token",
                    "Cookie": "session=private-value",
                    "X-Trace-Id": "trace-1",
                }
            ),
        )
        assert response.status_code == 201
        return response.json()["scan_id"]

    scan_id = api_call(control_app, handler)
    assert scan_id
    connection = sqlite3.connect(tmp_path / "oracle.sqlite3")
    try:
        rows = connection.execute("SELECT request_json FROM scans").fetchall()
    finally:
        connection.close()
    blob = " ".join(row[0] for row in rows)
    assert "super-secret-token" not in blob
    assert "private-value" not in blob
    assert "trace-1" in blob
    assert "[redacted]" in blob


def test_levenshtein_stops_at_the_budget() -> None:
    assert levenshtein("kitten", "sitting", max_distance=10) == 3
    assert levenshtein("kitten", "sitting", max_distance=2) == 3
    assert levenshtein("abc", "abc", max_distance=0) == 0
    assert levenshtein("", "abcd", max_distance=2) == 4
    assert levenshtein("flaw", "lawn") == 2


def test_large_document_comparison_is_bounded() -> None:
    base = "<p class='note'>section text block</p>" * 400
    # A single inserted space keeps the token multiset identical while still moving the ratio.
    mutated = base[:200] + " " + base[200:]
    started = time.perf_counter()
    profile = similarity_profile(base, mutated)
    elapsed = time.perf_counter() - started
    assert elapsed < 1.5, f"comparison took {elapsed:.2f}s"
    assert profile.lev_ratio > 0.99
    assert "windowed_comparison" in profile.reasons
    assert not profile.changed


def test_unrelated_documents_are_flagged_as_changed() -> None:
    profile = similarity_profile(
        "<html><body><h1>Invalid password</h1></body></html>",
        "<html><body><h1>Welcome back to the console</h1></body></html>",
    )
    assert profile.changed
    assert profile.lev_ratio < 0.99
