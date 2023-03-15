"""End to end: the prober against the in-process vulnerable target."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path

import httpx
import pytest

from oracle.probe_plan import build_plan, plan_from_payloads
from oracle.report import ScanConfig, ScanReport, build_report
from oracle.runner import Target, TimingRunner
from sandbox.vuln_app import create_app as create_sandbox_app

DELAY_MS = 40.0


def _run_boolean_scan(runner: TimingRunner, target: Target, template: str = "and_true"):
    plan = build_plan(templates=[template], encodings=["raw"])

    async def scenario():
        async with runner:
            return await runner.scan(target, plan, mode="boolean")

    return asyncio.run(scenario())


def test_confirms_a_delay_above_the_effect_threshold(runner_factory) -> None:
    runner = runner_factory()
    target = Target(url="http://sandbox/search", param="q")
    plan = build_plan(templates=["and_true"], encodings=["raw"])

    async def scenario():
        async with runner:
            return await runner.scan(
                target,
                plan,
                mode="timing",
                samples=20,
                alpha=0.001,
                min_effect_ms=10.0,
            )

    outcome = asyncio.run(scenario())
    assert len(outcome.timing) == 2
    by_truth = {item.probe.truth: item for item in outcome.timing}
    slow = by_truth[True]
    control = by_truth[False]
    assert slow.conclusion.deliberate is True
    assert slow.conclusion.reason == "significant"
    assert slow.conclusion.effect_ms == pytest.approx(DELAY_MS, abs=10.0)
    assert slow.conclusion.samples_used >= 10
    assert slow.failures == 0
    assert slow.requests == 2 * len(slow.baseline)
    assert control.conclusion.deliberate is False


def test_rejects_a_delay_below_the_effect_threshold(tmp_path: Path) -> None:
    app = create_sandbox_app(
        db_path=tmp_path / "fast.sqlite3",
        base_delay_ms=1.0,
        delay_ms=2.0,
    )
    plan = build_plan(templates=["and_true"], encodings=["raw"])
    target = Target(url="http://sandbox/search", param="q")

    async def scenario():
        client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://sandbox", timeout=15.0
        )
        runner = TimingRunner(client=client, owns_client=True, concurrency=1, timeout_s=15.0)
        async with runner:
            return await runner.scan(
                target,
                plan,
                mode="timing",
                samples=20,
                alpha=0.001,
                min_effect_ms=10.0,
            )

    outcome = asyncio.run(scenario())
    conclusion = outcome.timing[0].conclusion
    assert conclusion.deliberate is False
    assert abs(conclusion.effect_ms) < 10.0
    assert conclusion.reason in {"effect_too_small", "sample_cap"}


def test_boolean_channel_separates_true_and_false_predicates(runner_factory) -> None:
    runner = runner_factory()
    target = Target(url="http://sandbox/search", param="q")
    outcome = _run_boolean_scan(runner, target)
    by_truth = {measurement.probe.truth: measurement for measurement in outcome.structure}
    assert by_truth[True].profile.verdict == "changed"
    assert by_truth[False].profile.verdict == "stable"
    assert by_truth[True].probe_status == 200
    assert by_truth[True].baseline_bytes > 0


def test_user_endpoint_flags_only_the_false_predicate(runner_factory) -> None:
    runner = runner_factory()
    target = Target(url="http://sandbox/user", param="id", baseline_value="1")
    plan = plan_from_payloads(["1 AND 1=1 -- ", "1 AND 1=2 -- "])

    async def scenario():
        async with runner:
            return await runner.scan(target, plan, mode="boolean")

    outcome = asyncio.run(scenario())
    assert_probe, failed_probe = outcome.structure
    assert assert_probe.profile.verdict == "stable"
    assert assert_probe.probe_status == 200
    assert failed_probe.profile.verdict == "changed"
    assert failed_probe.probe_status == 404


def test_report_matches_the_documented_schema(runner_factory) -> None:
    runner = runner_factory()
    target = Target(url="http://sandbox/search", param="q")
    plan = build_plan(templates=["and_true"], encodings=["raw"])
    started = datetime.now(UTC)

    async def scenario():
        async with runner:
            return await runner.scan(target, plan, mode="both", samples=12, min_effect_ms=10.0)

    outcome = asyncio.run(scenario())
    report = build_report(
        scan_id="integration",
        target=target,
        plan_fingerprint=plan.fingerprint(),
        outcome=outcome,
        config=ScanConfig(
            mode="both",
            alpha=0.001,
            samples=12,
            min_effect_ms=10.0,
            param="q",
            method="GET",
        ),
        started_at=started,
        finished_at=datetime.now(UTC),
    )
    payload = json.loads(report.to_json())
    assert set(payload) == {
        "schema_version",
        "scan_id",
        "target_url",
        "plan_fingerprint",
        "started_at",
        "finished_at",
        "config",
        "payloads",
        "summary",
        "reproduction",
        "tool",
    }
    assert payload["summary"]["verdict"] == "vulnerable"
    assert payload["summary"]["timing_leaks"] == 1
    assert len(payload["payloads"]) == 2
    assert payload["payloads"][0]["verdict"] == "timing_and_structural"
    assert payload["payloads"][1]["verdict"] == "clean"
    timing = payload["payloads"][0]["timing"]
    assert timing["ci95"][0] <= timing["effect_ms"] <= timing["ci95"][1]
    assert timing["alpha_adjusted"] < timing["alpha"]
    assert timing["baseline"]["n"] >= 2
    ScanReport.model_validate(payload)
    assert "curl" in payload["reproduction"]
