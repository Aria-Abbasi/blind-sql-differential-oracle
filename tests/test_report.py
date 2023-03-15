"""Report model: verdicts, SARIF, text rendering and reproduction commands."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from oracle.boolean_diff import SimilarityProfile
from oracle.probe_plan import make_probe
from oracle.report import (
    SARIF_RULES,
    ScanConfig,
    ScanReport,
    build_report,
    curl_reproduction,
    payload_confidence,
    payload_verdict,
    render_text,
    summarise_verdicts,
    to_sarif,
)
from oracle.runner import StructureMeasurement, Target, TimingMeasurement
from oracle.stats_engine import Conclusion, TrimmedStats

NOW = datetime(2023, 3, 22, 17, 25, tzinfo=UTC)


def _arm(mean: float) -> TrimmedStats:
    return TrimmedStats(mean=mean, variance=0.4, n=10, removed=0, kept=(mean,))


def _conclusion(*, deliberate: bool, effect_ms: float = 41.0, reason: str = "significant"):
    return Conclusion(
        deliberate=deliberate,
        p_value=1e-6 if deliberate else 0.4,
        t_stat=-52.0 if deliberate else -0.4,
        df=17.4,
        effect_ms=effect_ms,
        ci95=(effect_ms - 3.0, effect_ms + 3.0),
        samples_used=10,
        reason=reason,
        looks=1,
        alpha_adjusted=0.0005,
        cohens_d=-61.0,
        effect_label="large",
        baseline=_arm(3.0),
        probe=_arm(3.0 + effect_ms),
        direction="probe_slower",
    )


def _timing_measurement(payload: str, *, deliberate: bool, effect_ms: float = 41.0):
    probe = make_probe(template="and_true", encoding="raw", truth=True, payload=payload)
    return TimingMeasurement(
        probe=probe,
        baseline=tuple([3.0] * 10),
        probe_samples=tuple([3.0 + effect_ms] * 10),
        conclusion=_conclusion(deliberate=deliberate, effect_ms=effect_ms),
        requests=20,
        failures=0,
        elapsed_s=1.2,
    )


def _structure_measurement(payload: str, *, verdict: str):
    probe = make_probe(template="and_true", encoding="raw", truth=True, payload=payload)
    profile = SimilarityProfile(
        jaccard=0.4 if verdict == "changed" else 1.0,
        lev_ratio=0.5 if verdict == "changed" else 1.0,
        added_tokens=("admin",) if verdict == "changed" else (),
        removed_tokens=("viewer",) if verdict == "changed" else (),
        verdict=verdict,
        reasons=("token_overlap",) if verdict == "changed" else (),
    )
    return StructureMeasurement(
        probe=probe,
        profile=profile,
        baseline_status=200,
        probe_status=200 if verdict == "stable" else 404,
        baseline_bytes=512,
        probe_bytes=480,
    )


def _report(*, deliberate: bool = True, structure_verdict: str = "changed") -> ScanReport:
    config = ScanConfig(
        mode="both",
        alpha=0.001,
        samples=10,
        min_effect_ms=10.0,
        param="q",
        method="GET",
    )
    outcome = type(
        "Outcome",
        (),
        {
            "timing": (_timing_measurement("' AND 1=1 -- ", deliberate=deliberate),),
            "structure": (_structure_measurement("' AND 1=1 -- ", verdict=structure_verdict),),
            "requests": 22,
            "failures": 0,
            "duration_s": 1.5,
            "requests_per_second": 14.666,
        },
    )()
    return build_report(
        scan_id="scan-1",
        target=Target(url="http://127.0.0.1:8099/search", param="q"),
        plan_fingerprint="a" * 64,
        outcome=outcome,  # type: ignore[arg-type]
        config=config,
        started_at=NOW,
        finished_at=NOW,
    )


def test_payload_verdict_combines_both_signals() -> None:
    timing_leak = _report().payloads[0].timing
    structure_leak = _report().payloads[0].structure
    assert payload_verdict(timing_leak, structure_leak) == "timing_and_structural"
    assert payload_verdict(timing_leak, None) == "timing_leak"
    assert payload_verdict(None, structure_leak) == "structural_leak"
    clean = _report(deliberate=False, structure_verdict="stable").payloads[0]
    assert payload_verdict(clean.timing, clean.structure) == "clean"
    assert payload_confidence(timing_leak, None) in {"high", "medium"}
    assert payload_confidence(None, None) == "low"


def test_report_summary_counts_and_round_trip() -> None:
    report = _report()
    assert report.summary.payload_count == 1
    assert report.summary.timing_leaks == 1
    assert report.summary.structural_leaks == 1
    assert report.summary.clean == 0
    assert report.summary.verdict == "vulnerable"
    assert report.payloads[0].verdict == "timing_and_structural"
    restored = ScanReport.model_validate_json(report.to_json())
    assert restored.summary == report.summary
    assert restored.payloads[0].timing.ci95 == report.payloads[0].timing.ci95


def test_clean_report_has_a_clean_verdict() -> None:
    report = _report(deliberate=False, structure_verdict="stable")
    assert report.summary.verdict == "clean"
    assert report.summary.timing_leaks == 0
    assert report.summary.structural_leaks == 0
    assert summarise_verdicts(report) == {"clean": 1}


def test_sarif_export_describes_the_leaks() -> None:
    sarif = to_sarif(_report())
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "blind-sql-differential-oracle"
    rule_ids = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert rule_ids == {rule["id"] for rule in SARIF_RULES}
    results = run["results"]
    assert [item["ruleId"] for item in results] == [
        "timing-side-channel",
        "structural-side-channel",
    ]
    assert results[0]["level"] == "error"
    assert results[1]["level"] == "warning"
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == (
        "http://127.0.0.1:8099/search"
    )
    assert results[0]["properties"]["effect_ms"] == pytest.approx(41.0)


def test_sarif_without_leaks_has_no_results() -> None:
    sarif = to_sarif(_report(deliberate=False, structure_verdict="stable"))
    assert sarif["runs"][0]["results"] == []


def test_text_rendering_mentions_the_verdict_and_the_probe() -> None:
    text = render_text(_report())
    assert "verdict VULNERABLE" in text
    assert "http://127.0.0.1:8099/search" in text
    assert "' AND 1=1 -- " in text
    assert "reproduce:" in text


def test_curl_reproduction_quotes_the_payload() -> None:
    target = Target(url="http://127.0.0.1:8099/search", param="q")
    probe = make_probe(
        template="and_true", encoding="raw", truth=True, payload="' AND 1=1 -- "
    )
    command = curl_reproduction(target, probe, delay_repeats=3)
    assert "seq 1 3" in command
    assert "--data-urlencode" in command
    assert "http://127.0.0.1:8099/search" in command
    assert "time_total" in command
