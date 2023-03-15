"""Async prober behaviour: retries, timeouts, structure and validation."""

from __future__ import annotations

import asyncio

import httpx
import pytest

from oracle.errors import InvalidRequest
from oracle.probe_plan import Probe, make_probe
from oracle.runner import Target, TimingRunner, summarise_samples, validate_target_url
from oracle.stats_engine import AdaptiveSampler


def _probe(payload: str = "' AND 1=1 -- ") -> Probe:
    return make_probe(template="and_true", encoding="raw", truth=True, payload=payload)


def _client(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler), base_url="http://target.test")


def test_transport_errors_are_retried_with_backoff() -> None:
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        if calls["count"] <= 2:
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(200, text="ok")

    async def scenario() -> list[float]:
        runner = TimingRunner(client=_client(handler), owns_client=True, max_retries=2)
        try:
            return await runner.measure_arm(Target(url="http://target.test/search"), "1", 1)
        finally:
            await runner.aclose()

    values = asyncio.run(scenario())
    assert len(values) == 1
    assert calls["count"] == 3


def test_timeouts_are_never_retried() -> None:
    calls = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["count"] += 1
        raise httpx.ReadTimeout("too slow", request=request)

    async def scenario() -> list[float]:
        runner = TimingRunner(client=_client(handler), owns_client=True, max_retries=2)
        try:
            return await runner.measure_arm(Target(url="http://target.test/search"), "1", 3)
        finally:
            await runner.aclose()

    assert asyncio.run(scenario()) == []
    assert calls["count"] == 3


def test_dropped_samples_are_counted_instead_of_raising() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("down", request=request)

    async def scenario():
        runner = TimingRunner(client=_client(handler), owns_client=True, max_retries=0)
        sampler = AdaptiveSampler(alpha=0.001, min_effect_ms=5.0, max_samples=10)
        target = Target(url="http://target.test/search")
        try:
            return await runner.measure_probe(target, _probe(), sampler)
        finally:
            await runner.aclose()

    measurement = asyncio.run(scenario())
    assert measurement.failures == measurement.requests == 20
    assert measurement.conclusion.deliberate is False
    assert measurement.conclusion.reason == "insufficient_data"


def test_measure_structure_compares_the_two_bodies() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        value = request.url.params.get("q", "")
        if value == "TRUE":
            return httpx.Response(200, text="<div><p>admin record</p><p>role: admin</p></div>")
        return httpx.Response(200, text="<div><p>no rows</p></div>")

    async def scenario():
        runner = TimingRunner(client=_client(handler), owns_client=True)
        target = Target(url="http://target.test/search", param="q", baseline_value="zzz")
        probe = _probe("TRUE")
        try:
            return await runner.measure_structure(target, probe)
        finally:
            await runner.aclose()

    measurement = asyncio.run(scenario())
    assert measurement.profile.verdict == "changed"
    assert measurement.baseline_status == 200
    assert measurement.probe_status == 200
    assert measurement.baseline_bytes > 0


def test_validate_target_url_rejects_unsafe_values() -> None:
    assert validate_target_url("http://127.0.0.1:8099/search") == "http://127.0.0.1:8099/search"
    assert validate_target_url(" https://example.test/a?b=1 ") == "https://example.test/a?b=1"
    for bad in (
        "",
        "ftp://example.test/x",
        "http://",
        "http://user:secret@example.test/",
        "http://exa mple.test/",
        "http://example.test/" + "a" * 4096,
    ):
        with pytest.raises(InvalidRequest):
            validate_target_url(bad)


def test_target_validates_method_and_param() -> None:
    with pytest.raises(InvalidRequest):
        Target(url="http://example.test/", method="DELETE")
    with pytest.raises(InvalidRequest):
        Target(url="http://example.test/", param="bad param")
    with pytest.raises(InvalidRequest):
        Target(url="http://example.test/", baseline_value="bad\nvalue")
    target = Target(url="http://example.test/", param="user_id", method="get")
    assert target.method == "GET"


def test_scan_rejects_invalid_configuration() -> None:
    runner = TimingRunner()

    async def scenario() -> None:
        target = Target(url="http://target.test/search")
        probe = _probe()
        from oracle.probe_plan import ProbePlan

        plan = ProbePlan(probes=(probe,), templates=("and_true",), encodings=("raw",))
        with pytest.raises(InvalidRequest):
            await runner.scan(target, plan, mode="sideways")
        with pytest.raises(InvalidRequest):
            await runner.scan(target, plan, samples=2)
        with pytest.raises(InvalidRequest):
            await runner.scan(target, plan, alpha=0.0)
        await runner.aclose()

    asyncio.run(scenario())


def test_summarise_samples_reports_basic_statistics() -> None:
    summary = summarise_samples([1.0, 2.0, 3.0, 4.0])
    assert summary["count"] == 4.0
    assert summary["min"] == 1.0
    assert summary["max"] == 4.0
    assert summary["mean"] == 2.5
    assert summarise_samples([])["count"] == 0.0
