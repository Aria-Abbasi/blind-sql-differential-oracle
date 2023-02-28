"""Report model: JSON document, SARIF rendering, text summary and reproduction command."""

from __future__ import annotations

import platform
import shlex
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from oracle import __version__
from oracle.probe_plan import Probe
from oracle.runner import ScanOutcome, StructureMeasurement, Target, TimingMeasurement

SCHEMA_VERSION = "1.0"
TOOL_NAME = "blind-sql-differential-oracle"


class ArmSummary(BaseModel):
    """One measurement arm after trimming."""

    mean: float
    variance: float
    sd: float
    n: int
    removed: int


class TimingSummary(BaseModel):
    """Statistical verdict for one payload."""

    deliberate: bool
    p_value: float
    t_stat: float
    df: float
    effect_ms: float
    ci95: tuple[float, float]
    cohens_d: float
    effect_label: str
    samples_used: int
    looks: int
    alpha: float
    alpha_adjusted: float
    reason: str
    direction: str
    baseline: ArmSummary | None = None
    probe: ArmSummary | None = None
    requests: int = 0
    failures: int = 0


class StructureSummary(BaseModel):
    """Structural comparison summary for one payload."""

    verdict: str
    jaccard: float
    lev_ratio: float
    added_tokens: list[str] = Field(default_factory=list)
    removed_tokens: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    baseline_status: int = 0
    probe_status: int = 0
    baseline_bytes: int = 0
    probe_bytes: int = 0


class PayloadResult(BaseModel):
    """Everything the scan learned about one payload."""

    probe_id: str
    template: str
    encoding: str
    truth: bool
    payload: str
    verdict: str
    confidence: str
    timing: TimingSummary | None = None
    structure: StructureSummary | None = None


class ScanConfig(BaseModel):
    """Effective probe configuration, copied into the report for reproducibility."""

    mode: str
    alpha: float
    samples: int
    min_effect_ms: float
    param: str
    method: str
    concurrency: int = 4
    request_timeout_s: float = 5.0
    inter_request_delay_ms: float = 0.0


class ScanSummary(BaseModel):
    """Aggregate counts and throughput."""

    payload_count: int
    timing_leaks: int
    structural_leaks: int
    clean: int
    inconclusive: int
    verdict: str
    requests: int
    failures: int
    duration_s: float
    requests_per_second: float


class ToolInfo(BaseModel):
    """Provenance block."""

    name: str = TOOL_NAME
    version: str = __version__
    python: str = platform.python_version()
    platform: str = platform.system()


class ScanReport(BaseModel):
    """The document written to disk and served by GET /api/report/{id}.json."""

    schema_version: str = SCHEMA_VERSION
    scan_id: str
    target_url: str
    plan_fingerprint: str
    started_at: str
    finished_at: str
    config: ScanConfig
    payloads: list[PayloadResult]
    summary: ScanSummary
    reproduction: str
    tool: ToolInfo = Field(default_factory=ToolInfo)

    def to_json(self, *, indent: int = 2) -> str:
        return self.model_dump_json(indent=indent)

    def to_sarif(self) -> dict[str, Any]:
        return to_sarif(self)

    def render_text(self) -> str:
        return render_text(self)


def _arm(value: Any) -> ArmSummary | None:
    if value is None:
        return None
    return ArmSummary(
        mean=float(value.mean),
        variance=float(value.variance),
        sd=float(value.sd),
        n=int(value.n),
        removed=int(value.removed),
    )


def timing_summary(measurement: TimingMeasurement, *, alpha: float) -> TimingSummary:
    conclusion = measurement.conclusion
    return TimingSummary(
        deliberate=conclusion.deliberate,
        p_value=conclusion.p_value,
        t_stat=conclusion.t_stat,
        df=conclusion.df,
        effect_ms=conclusion.effect_ms,
        ci95=(conclusion.ci95[0], conclusion.ci95[1]),
        cohens_d=conclusion.cohens_d,
        effect_label=conclusion.effect_label,
        samples_used=conclusion.samples_used,
        looks=conclusion.looks,
        alpha=alpha,
        alpha_adjusted=conclusion.alpha_adjusted,
        reason=conclusion.reason,
        direction=conclusion.direction,
        baseline=_arm(conclusion.baseline),
        probe=_arm(conclusion.probe),
        requests=measurement.requests,
        failures=measurement.failures,
    )


def structure_summary(measurement: StructureMeasurement) -> StructureSummary:
    profile = measurement.profile
    return StructureSummary(
        verdict=profile.verdict,
        jaccard=profile.jaccard,
        lev_ratio=profile.lev_ratio,
        added_tokens=list(profile.added_tokens),
        removed_tokens=list(profile.removed_tokens),
        reasons=list(profile.reasons),
        baseline_status=measurement.baseline_status,
        probe_status=measurement.probe_status,
        baseline_bytes=measurement.baseline_bytes,
        probe_bytes=measurement.probe_bytes,
    )


def payload_verdict(timing: TimingSummary | None, structure: StructureSummary | None) -> str:
    """Combine the two signals into one label for the console and the report."""
    timing_leak = timing is not None and timing.deliberate
    structure_leak = structure is not None and structure.verdict == "changed"
    if timing_leak and structure_leak:
        return "timing_and_structural"
    if timing_leak:
        return "timing_leak"
    if structure_leak:
        return "structural_leak"
    if timing is not None and timing.reason == "insufficient_data":
        return "inconclusive"
    return "clean"


def payload_confidence(timing: TimingSummary | None, structure: StructureSummary | None) -> str:
    """Coarse confidence bucket shown next to the verdict chip."""
    if timing is not None and timing.deliberate:
        return "high" if timing.samples_used >= 30 else "medium"
    if structure is not None and structure.verdict == "changed":
        strength = 1.0 - structure.lev_ratio
        return "high" if strength > 0.05 else "medium"
    if timing is not None and timing.reason == "insufficient_data":
        return "low"
    return "low" if timing is None else "medium"


def curl_reproduction(
    target: Target,
    probe: Probe,
    *,
    delay_repeats: int = 5,
) -> str:
    """A shell command that reproduces the probe by hand."""
    repeats = max(1, delay_repeats)
    data_flag = "--data-urlencode" if target.method == "POST" else "--get --data-urlencode"
    quoted_payload = shlex.quote(f"{target.param}={probe.payload}")
    command = (
        f"for i in $(seq 1 {repeats}); do "
        f"curl -sS -o /dev/null -w '%{{time_total}}\\n' {data_flag} {quoted_payload} "
        f"{shlex.quote(target.url)}; done"
    )
    return command


def build_report(
    *,
    scan_id: str,
    target: Target,
    plan_fingerprint: str,
    outcome: ScanOutcome,
    config: ScanConfig,
    started_at: datetime,
    finished_at: datetime,
    reproduction_probe: Probe | None = None,
) -> ScanReport:
    """Assemble a report from raw measurements."""
    by_probe: dict[str, PayloadResult] = {}
    for measurement in outcome.timing:
        probe = measurement.probe
        summary = timing_summary(measurement, alpha=config.alpha)
        by_probe[probe.probe_id] = PayloadResult(
            probe_id=probe.probe_id,
            template=probe.template,
            encoding=probe.encoding,
            truth=probe.truth,
            payload=probe.payload,
            verdict="clean",
            confidence="low",
            timing=summary,
            structure=None,
        )
    for measurement in outcome.structure:
        probe = measurement.probe
        summary = structure_summary(measurement)
        existing = by_probe.get(probe.probe_id)
        if existing is None:
            existing = PayloadResult(
                probe_id=probe.probe_id,
                template=probe.template,
                encoding=probe.encoding,
                truth=probe.truth,
                payload=probe.payload,
                verdict="clean",
                confidence="low",
            )
            by_probe[probe.probe_id] = existing
        existing.structure = summary

    payloads = list(by_probe.values())
    for payload in payloads:
        payload.verdict = payload_verdict(payload.timing, payload.structure)
        payload.confidence = payload_confidence(payload.timing, payload.structure)

    timing_leaks = sum(1 for item in payloads if item.timing is not None and item.timing.deliberate)
    structural_leaks = sum(
        1 for item in payloads if item.structure is not None and item.structure.verdict == "changed"
    )
    clean = sum(1 for item in payloads if item.verdict == "clean")
    inconclusive = sum(1 for item in payloads if item.verdict == "inconclusive")
    if timing_leaks or structural_leaks:
        overall = "vulnerable"
    elif inconclusive and not clean:
        overall = "inconclusive"
    else:
        overall = "clean"

    probe_for_curl = reproduction_probe or (payloads[0] if payloads else None)
    if probe_for_curl is not None:
        reproduction = curl_reproduction(
            target,
            Probe(
                probe_id=probe_for_curl.probe_id,
                template=probe_for_curl.template,
                encoding=probe_for_curl.encoding,
                truth=probe_for_curl.truth,
                payload=probe_for_curl.payload,
            ),
        )
    else:
        reproduction = curl_reproduction(
            target,
            Probe(
                probe_id="baseline",
                template="baseline",
                encoding="raw",
                truth=False,
                payload=target.baseline_value,
            ),
        )

    return ScanReport(
        scan_id=scan_id,
        target_url=target.url,
        plan_fingerprint=plan_fingerprint,
        started_at=started_at.astimezone(UTC).isoformat(),
        finished_at=finished_at.astimezone(UTC).isoformat(),
        config=config,
        payloads=payloads,
        summary=ScanSummary(
            payload_count=len(payloads),
            timing_leaks=timing_leaks,
            structural_leaks=structural_leaks,
            clean=clean,
            inconclusive=inconclusive,
            verdict=overall,
            requests=outcome.requests,
            failures=outcome.failures,
            duration_s=round(outcome.duration_s, 4),
            requests_per_second=round(outcome.requests_per_second, 3),
        ),
        reproduction=reproduction,
    )


SARIF_RULES: list[dict[str, Any]] = [
    {
        "id": "timing-side-channel",
        "name": "ConditionalResponseDelay",
        "shortDescription": {"text": "A payload changes the response time of the target."},
        "fullDescription": {
            "text": (
                "The interleaved Welch test rejects the null hypothesis at the corrected "
                "alpha and the measured delay is at least the configured minimum effect."
            )
        },
        "defaultConfiguration": {"level": "error"},
    },
    {
        "id": "structural-side-channel",
        "name": "StructuralResponseDifference",
        "shortDescription": {"text": "A payload changes the structure of the response."},
        "fullDescription": {
            "text": (
                "After volatile tokens are masked, the token multiset or the revision ratio "
                "still differ between the baseline and the probe response."
            )
        },
        "defaultConfiguration": {"level": "warning"},
    },
]


def to_sarif(report: ScanReport) -> dict[str, Any]:
    """Render the report as a SARIF 2.1.0 log."""
    results: list[dict[str, Any]] = []
    for payload in report.payloads:
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": report.target_url},
                "region": {"startLine": 1},
            }
        }
        if payload.timing is not None and payload.timing.deliberate:
            timing = payload.timing
            results.append(
                {
                    "ruleId": "timing-side-channel",
                    "level": "error",
                    "message": {
                        "text": (
                            f"Conditional delay of {timing.effect_ms:.2f} ms "
                            f"(95% CI {timing.ci95[0]:.2f}..{timing.ci95[1]:.2f}, "
                            f"p={timing.p_value:.3g}, n={timing.samples_used}) "
                            f"for payload {payload.probe_id}."
                        )
                    },
                    "locations": [location],
                    "properties": {
                        "probe_id": payload.probe_id,
                        "payload": payload.payload,
                        "template": payload.template,
                        "encoding": payload.encoding,
                        "effect_ms": round(timing.effect_ms, 3),
                        "p_value": timing.p_value,
                        "alpha_adjusted": timing.alpha_adjusted,
                        "effect_label": timing.effect_label,
                    },
                }
            )
        if payload.structure is not None and payload.structure.verdict == "changed":
            structure = payload.structure
            results.append(
                {
                    "ruleId": "structural-side-channel",
                    "level": "warning",
                    "message": {
                        "text": (
                            f"Structural change for payload {payload.probe_id}: "
                            f"jaccard={structure.jaccard:.4f}, "
                            f"lev_ratio={structure.lev_ratio:.4f}, "
                            f"reasons={', '.join(structure.reasons) or 'token difference'}."
                        )
                    },
                    "locations": [location],
                    "properties": {
                        "probe_id": payload.probe_id,
                        "payload": payload.payload,
                        "jaccard": round(structure.jaccard, 6),
                        "lev_ratio": round(structure.lev_ratio, 6),
                        "added_tokens": structure.added_tokens[:20],
                        "removed_tokens": structure.removed_tokens[:20],
                    },
                }
            )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": report.tool.version,
                        "informationUri": "https://github.com/Aria-Abbasi/blind-sql-differential-oracle",
                        "rules": SARIF_RULES,
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "startTimeUtc": report.started_at,
                        "endTimeUtc": report.finished_at,
                    }
                ],
                "results": results,
                "properties": {
                    "scan_id": report.scan_id,
                    "verdict": report.summary.verdict,
                    "payload_count": report.summary.payload_count,
                },
            }
        ],
    }


def render_text(report: ScanReport) -> str:
    """Human readable summary used by the CLI and the logs."""
    lines = [
        f"scan {report.scan_id}",
        f"target {report.target_url}",
        f"mode {report.config.mode}  alpha {report.config.alpha}  samples {report.config.samples}",
        (
            f"verdict {report.summary.verdict.upper()}  "
            f"payloads {report.summary.payload_count}  "
            f"timing {report.summary.timing_leaks}  "
            f"structural {report.summary.structural_leaks}  "
            f"clean {report.summary.clean}"
        ),
        (
            f"requests {report.summary.requests}  failures {report.summary.failures}  "
            f"duration {report.summary.duration_s:.2f}s  "
            f"rate {report.summary.requests_per_second:.1f} req/s"
        ),
        "",
    ]
    header = f"{'probe':44} {'signal':10} {'verdict':22} {'p-value':>10} {'effect ms':>10}"
    lines.append(header)
    lines.append("-" * len(header))
    for payload in report.payloads:
        if payload.timing is not None:
            signal = "timing"
            p_value = f"{payload.timing.p_value:.3g}"
            effect = f"{payload.timing.effect_ms:+.2f}"
        elif payload.structure is not None:
            signal = "boolean"
            p_value = "-"
            effect = "-"
        else:
            signal = "-"
            p_value = "-"
            effect = "-"
        lines.append(
            f"{payload.probe_id[:44]:44} {signal:10} {payload.verdict:22} "
            f"{p_value:>10} {effect:>10}"
        )
    lines.append("")
    lines.append(f"reproduce: {report.reproduction}")
    return "\n".join(lines)


def utc_now() -> datetime:
    return datetime.now(UTC)


def summarise_verdicts(report: ScanReport) -> dict[str, int]:
    """Count payloads per verdict label, for the CLI exit code and the console."""
    counts: dict[str, int] = {}
    for payload in report.payloads:
        counts[payload.verdict] = counts.get(payload.verdict, 0) + 1
    return counts
