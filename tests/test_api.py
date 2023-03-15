"""Control plane: scan lifecycle, distributions, downloads and validation."""

from __future__ import annotations

import asyncio
import time

import httpx
import pytest


def _scan_body(**overrides):
    body = {
        "target_url": "http://sandbox/search",
        "templates": ["and_true"],
        "encodings": ["raw"],
        "mode": "both",
        "samples": 10,
        "alpha": 0.001,
        "min_effect_ms": 10.0,
        "max_payloads": 2,
    }
    body.update(overrides)
    return body


async def _wait_for_scan(client: httpx.AsyncClient, scan_id: str, timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    detail = None
    while time.monotonic() < deadline:
        response = await client.get(f"/api/scans/{scan_id}")
        assert response.status_code == 200
        detail = response.json()
        if detail["status"] in {"completed", "failed"}:
            return detail
        await asyncio.sleep(0.05)
    raise AssertionError(f"scan did not finish in time: {detail}")


def test_scan_lifecycle_produces_a_full_report(control_app, api_call) -> None:
    async def handler(client: httpx.AsyncClient):
        health = await client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["sandbox_running"] is False

        created = await client.post("/api/scans", json=_scan_body())
        assert created.status_code == 201
        body = created.json()
        assert body["payload_count"] == 2
        assert body["mode"] == "both"
        assert len(body["fingerprint"]) == 64
        scan_id = body["scan_id"]

        detail = await _wait_for_scan(client, scan_id)
        assert detail["status"] == "completed", detail
        assert detail["progress"]["percent"] == 100.0
        assert detail["progress"]["done"] == 2
        report = detail["report"]
        assert report["summary"]["verdict"] == "vulnerable"
        assert report["summary"]["timing_leaks"] == 1
        assert report["payloads"][0]["timing"]["deliberate"] is True
        assert report["payloads"][1]["timing"]["deliberate"] is False

        distributions = await client.get(f"/api/scans/{scan_id}/distributions")
        assert distributions.status_code == 200
        payload = distributions.json()
        assert payload["scan_id"] == scan_id
        assert payload["alpha_adjusted"] > 0
        first = payload["payloads"][0]
        assert len(first["baseline"]) >= 10
        assert len(first["probe"]) >= 10
        assert first["curve"]
        assert {"n", "p_value", "t_stat", "effect_ms", "ci_low", "ci_high"} <= set(
            first["curve"][0]
        )

        download = await client.get(f"/api/report/{scan_id}.json")
        assert download.status_code == 200
        assert download.headers["content-disposition"].startswith("attachment;")
        assert download.json()["scan_id"] == scan_id

        sarif = await client.get(f"/api/report/{scan_id}.json", params={"format": "sarif"})
        assert sarif.status_code == 200
        assert sarif.json()["version"] == "2.1.0"
        assert sarif.json()["runs"][0]["results"]

        listing = await client.get("/api/scans")
        assert listing.status_code == 200
        assert listing.json()["total"] == 1
        assert listing.json()["items"][0]["has_report"] is True

    api_call(control_app, handler)


def test_custom_payloads_are_scanned(control_app, api_call) -> None:
    async def handler(client: httpx.AsyncClient):
        created = await client.post(
            "/api/scans",
            json=_scan_body(payloads=["' AND 1=1 -- "], mode="boolean"),
        )
        assert created.status_code == 201
        scan_id = created.json()["scan_id"]
        detail = await _wait_for_scan(client, scan_id)
        assert detail["status"] == "completed", detail
        payloads = detail["report"]["payloads"]
        assert [item["payload"] for item in payloads] == ["' AND 1=1 -- "]
        assert payloads[0]["structure"]["verdict"] == "changed"

    api_call(control_app, handler)


@pytest.mark.parametrize(
    "overrides",
    [
        {"target_url": "ftp://example.test/search"},
        {"target_url": "http://user:secret@example.test/search"},
        {"target_url": "not-a-url"},
        {"payloads": []},
        {"samples": 2},
        {"alpha": 0.0},
        {"templates": ["unknown"]},
        {"encodings": ["base64"]},
        {"mode": "sideways"},
        {"unexpected": True},
    ],
)
def test_invalid_requests_are_rejected_with_a_structured_error(
    control_app, api_call, overrides
) -> None:
    async def handler(client: httpx.AsyncClient):
        response = await client.post("/api/scans", json=_scan_body(**overrides))
        assert response.status_code == 422
        payload = response.json()
        assert payload["error"]["code"] == "validation_error"
        assert payload["error"]["details"]["errors"]

    api_call(control_app, handler)


def test_boolean_only_scan_has_no_distributions(control_app, api_call) -> None:
    """A boolean scan records no timings, so the endpoint must answer with an empty list."""

    async def handler(client: httpx.AsyncClient):
        created = await client.post("/api/scans", json=_scan_body(mode="boolean"))
        assert created.status_code == 201
        scan_id = created.json()["scan_id"]
        detail = await _wait_for_scan(client, scan_id)
        assert detail["status"] == "completed", detail
        response = await client.get(f"/api/scans/{scan_id}/distributions")
        assert response.status_code == 200
        assert response.json()["scan_id"] == scan_id
        assert response.json()["payloads"] == []

    api_call(control_app, handler)


def test_service_builds_a_runner_from_the_request(tmp_path) -> None:
    """Concurrency and inter-request delay from the request reach the prober."""
    from oracle.config import Settings
    from oracle.store import ScanStore
    from server.service import ScanService

    settings = Settings(db_path=str(tmp_path / "oracle.sqlite3"))
    service = ScanService(ScanStore(tmp_path / "oracle.sqlite3"), settings=settings)
    runner = service.build_runner(concurrency=2, inter_request_delay_ms=5.0)
    assert runner.concurrency == 2
    assert runner.delay_s == pytest.approx(0.005)
    assert runner.timeout_s == settings.request_timeout_s


def test_unknown_scan_returns_a_structured_404(control_app, api_call) -> None:
    async def handler(client: httpx.AsyncClient):
        detail = await client.get("/api/scans/missing")
        assert detail.status_code == 404
        assert detail.json()["error"]["code"] == "not_found"
        report = await client.get("/api/report/missing.json")
        assert report.status_code == 404
        distributions = await client.get("/api/scans/missing/distributions")
        assert distributions.status_code == 404

    api_call(control_app, handler)


def test_scan_listing_paginates(control_app, api_call) -> None:
    async def handler(client: httpx.AsyncClient):
        for _ in range(3):
            created = await client.post(
                "/api/scans", json=_scan_body(mode="boolean", max_payloads=2)
            )
            assert created.status_code == 201
            await _wait_for_scan(client, created.json()["scan_id"])
        first = await client.get("/api/scans", params={"limit": 2})
        assert first.json()["total"] == 3
        assert len(first.json()["items"]) == 2
        second = await client.get("/api/scans", params={"limit": 2, "offset": 2})
        assert len(second.json()["items"]) == 1
        assert first.json()["limit"] == 2
        bad = await client.get("/api/scans", params={"limit": 0})
        assert bad.status_code == 422

    api_call(control_app, handler)


def test_template_catalogue_matches_the_plan_module(control_app, api_call) -> None:
    async def handler(client: httpx.AsyncClient):
        response = await client.get("/api/templates")
        assert response.status_code == 200
        body = response.json()
        assert {item["name"] for item in body["templates"]} == {
            "or_true",
            "and_true",
            "string_tautology",
            "nested_predicate",
            "boundary_compare",
        }
        assert len(body["encodings"]) == 6
        assert body["defaults"]["alpha"] == 0.001

    api_call(control_app, handler)


def test_sandbox_control_is_disabled_by_default(control_app, api_call) -> None:
    async def handler(client: httpx.AsyncClient):
        response = await client.post("/api/sandbox/start")
        assert response.status_code == 409
        assert response.json()["error"]["code"] == "sandbox_error"
        status = await client.get("/api/sandbox")
        assert status.status_code == 200
        assert status.json() == {
            "allow_sandbox": False,
            "running": False,
            "url": None,
            "port": None,
            "delay_ms": None,
            "base_delay_ms": None,
        }

    api_call(control_app, handler)


def test_sandbox_starts_on_a_real_port_and_stops(sandbox_control_app, api_call) -> None:
    async def handler(client: httpx.AsyncClient):
        started = await client.post("/api/sandbox/start", params={"delay_ms": 5})
        assert started.status_code == 201
        body = started.json()
        assert body["running"] is True
        assert body["url"].startswith("http://127.0.0.1:")
        assert body["delay_ms"] == 5.0

        async with httpx.AsyncClient(timeout=15.0, trust_env=False) as probe:
            health = await probe.get(f"{body['url']}/healthz")
            assert health.status_code == 200
            assert health.json()["vulnerable"] is True
            assert health.json()["users"] == 50

        duplicate = await client.post("/api/sandbox/start")
        assert duplicate.status_code == 409

        stopped = await client.post("/api/sandbox/stop")
        assert stopped.status_code == 200
        assert stopped.json()["running"] is False

    api_call(sandbox_control_app, handler)
