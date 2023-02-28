"""Async prober: interleaved arms, jitter control and transport-only retries.

Statistical requirements that shaped this module:

* Both arms are probed in strict A,B,A,B order inside a batch. Any drift in target load is
  shared by both arms instead of being attributed to the payload.
* One client with keep-alive is reused for the whole scan; reconnect cost would otherwise
  leak into the baseline arm.
* Requests are only retried on transport errors (connection reset, refused, protocol
  errors). A slow response is never retried: it is signal, and retrying it would censor the
  right tail of the distribution we are trying to measure.
"""

from __future__ import annotations

import asyncio
import logging
import random
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

from oracle.boolean_diff import SimilarityProfile, structural_difference
from oracle.errors import InvalidRequest, TargetError
from oracle.logging_utils import log_event, redact_url
from oracle.probe_plan import Probe, ProbePlan
from oracle.stats_engine import AdaptiveSampler, Conclusion

LOGGER = logging.getLogger("oracle.runner")

ALLOWED_METHODS = ("GET", "POST")
MAX_BODY_BYTES = 1_000_000
_PARAM_NAME = re.compile(r"^[A-Za-z0-9_\-\[\].]{1,64}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def validate_target_url(url: str) -> str:
    """Structural validation of a probe target.

    This is not an SSRF guard: the tool is meant to probe systems the operator owns, and
    the control plane binds to loopback by default (see README, Security section). It does
    reject anything that is not an absolute http(s) URL without embedded credentials.
    """
    if not isinstance(url, str):
        raise InvalidRequest("target_url must be a string")
    candidate = url.strip()
    if not candidate:
        raise InvalidRequest("target_url must not be empty")
    if len(candidate) > 2048:
        raise InvalidRequest("target_url must be at most 2048 characters")
    if _CONTROL.search(candidate) or " " in candidate:
        raise InvalidRequest("target_url must not contain whitespace or control characters")
    try:
        parts = urlsplit(candidate)
        port = parts.port
    except ValueError as exc:
        raise InvalidRequest(f"target_url is not a valid URL: {exc}") from exc
    if parts.scheme not in {"http", "https"}:
        raise InvalidRequest("target_url scheme must be http or https")
    if not parts.hostname:
        raise InvalidRequest("target_url must include a host")
    if parts.username or parts.password:
        raise InvalidRequest("target_url must not embed credentials")
    if port is not None and not 0 < port < 65536:
        raise InvalidRequest("target_url port is out of range")
    return candidate


def validate_param_name(param: str) -> str:
    """The injectable parameter name must be a plain query/form key."""
    if not isinstance(param, str) or not _PARAM_NAME.match(param):
        raise InvalidRequest(
            "param must be a query key of 1 to 64 letters, digits, dashes, dots or brackets"
        )
    return param


@dataclass(frozen=True)
class Target:
    """Where and how to send a probe."""

    url: str
    method: str = "GET"
    param: str = "q"
    baseline_value: str = "zzz"
    headers: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        method = self.method.upper()
        if method not in ALLOWED_METHODS:
            raise InvalidRequest(f"method must be one of {list(ALLOWED_METHODS)}")
        object.__setattr__(self, "method", method)
        validate_target_url(self.url)
        validate_param_name(self.param)
        if len(self.baseline_value) > 200 or _CONTROL.search(self.baseline_value):
            raise InvalidRequest("baseline_value must be short and free of control characters")

    def label(self) -> str:
        return redact_url(self.url)


@dataclass(frozen=True)
class Sample:
    """One timed request."""

    elapsed_ms: float
    status_code: int
    body: str
    body_bytes: int


@dataclass(frozen=True)
class TimingMeasurement:
    """Timing verdict plus the raw arm samples for one payload."""

    probe: Probe
    baseline: tuple[float, ...]
    probe_samples: tuple[float, ...]
    conclusion: Conclusion
    requests: int
    failures: int
    elapsed_s: float

    def to_dict(self) -> dict[str, object]:
        return {
            "probe": self.probe.to_dict(),
            "baseline": list(self.baseline),
            "probe_samples": list(self.probe_samples),
            "conclusion": self.conclusion.to_dict(),
            "requests": self.requests,
            "failures": self.failures,
            "elapsed_s": self.elapsed_s,
        }


@dataclass(frozen=True)
class StructureMeasurement:
    """Structural comparison of one baseline/probe response pair."""

    probe: Probe
    profile: SimilarityProfile
    baseline_status: int
    probe_status: int
    baseline_bytes: int
    probe_bytes: int

    def to_dict(self) -> dict[str, object]:
        return {
            "probe": self.probe.to_dict(),
            "profile": self.profile.to_dict(),
            "baseline_status": self.baseline_status,
            "probe_status": self.probe_status,
            "baseline_bytes": self.baseline_bytes,
            "probe_bytes": self.probe_bytes,
        }


@dataclass(frozen=True)
class ScanOutcome:
    """Everything one scan produced."""

    timing: tuple[TimingMeasurement, ...] = ()
    structure: tuple[StructureMeasurement, ...] = ()
    requests: int = 0
    failures: int = 0
    duration_s: float = 0.0

    @property
    def requests_per_second(self) -> float:
        if self.duration_s <= 0:
            return 0.0
        return self.requests / self.duration_s


ProgressCallback = Callable[[int, int, Probe], None]


class TimingRunner:
    """Runs interleaved timing and structural probes against one target."""

    def __init__(
        self,
        *,
        inter_request_delay_ms: float = 0.0,
        jitter_ms: float = 0.0,
        timeout_s: float = 5.0,
        max_retries: int = 2,
        concurrency: int = 4,
        client: httpx.AsyncClient | None = None,
        owns_client: bool | None = None,
        user_agent: str = "blind-sql-differential-oracle/1.0",
        rng: random.Random | None = None,
    ) -> None:
        if inter_request_delay_ms < 0:
            raise InvalidRequest("inter_request_delay_ms must be non negative")
        if jitter_ms < 0:
            raise InvalidRequest("jitter_ms must be non negative")
        if timeout_s <= 0:
            raise InvalidRequest("timeout_s must be positive")
        if not 0 <= max_retries <= 5:
            raise InvalidRequest("max_retries must be between 0 and 5")
        if not 1 <= concurrency <= 32:
            raise InvalidRequest("concurrency must be between 1 and 32")
        self.delay_s = inter_request_delay_ms / 1000.0
        self.jitter_s = jitter_ms / 1000.0
        self.timeout_s = timeout_s
        self.max_retries = max_retries
        self.concurrency = concurrency
        self.user_agent = user_agent
        self._client = client
        # A caller supplied client is left open unless the caller says otherwise.
        self._owns_client = (client is None) if owns_client is None else bool(owns_client)
        self._rng = rng or random.Random()
        self._requests = asyncio.Semaphore(concurrency)

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self.timeout_s,
                follow_redirects=False,
                # Ambient proxy variables would route loopback probes through an HTTP proxy,
                # which both breaks local targets and adds the proxy's own latency to the
                # distribution being measured.
                trust_env=False,
                headers={"User-Agent": self.user_agent},
            )
        return self._client

    async def aclose(self) -> None:
        """Close the client when this runner created it."""
        if self._client is not None and self._owns_client:
            await self._client.aclose()
        self._client = None

    async def __aenter__(self) -> TimingRunner:
        await self._ensure_client()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def _pause(self) -> None:
        wait = self.delay_s
        if self.jitter_s:
            wait += self._rng.uniform(0.0, self.jitter_s)
        if wait > 0:
            await asyncio.sleep(wait)

    async def _request_once(self, target: Target, value: str) -> Sample:
        client = await self._ensure_client()
        started = time.perf_counter()
        if target.method == "POST":
            response = await client.request(
                target.method,
                target.url,
                data={target.param: value},
                headers=dict(target.headers),
            )
        else:
            response = await client.request(
                target.method,
                target.url,
                params={target.param: value},
                headers=dict(target.headers),
            )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        raw = response.content[:MAX_BODY_BYTES]
        return Sample(
            elapsed_ms=elapsed_ms,
            status_code=response.status_code,
            body=raw.decode(response.encoding or "utf-8", "replace"),
            body_bytes=len(raw),
        )

    async def _request_with_retry(self, target: Target, value: str) -> Sample:
        """Send one request, retrying transport failures only."""
        attempt = 0
        while True:
            try:
                return await self._request_once(target, value)
            except httpx.TimeoutException as exc:
                raise TargetError(
                    "target did not answer before the probe timeout",
                    details={"url": target.label(), "timeout_s": self.timeout_s},
                ) from exc
            except httpx.TransportError as exc:
                if attempt >= self.max_retries:
                    raise TargetError(
                        "target transport failed after retries",
                        details={"url": target.label(), "attempts": attempt + 1},
                    ) from exc
                attempt += 1
                await asyncio.sleep(min(0.5, 0.05 * (2**attempt)))
                log_event(
                    LOGGER,
                    "probe.retry",
                    level=logging.WARNING,
                    url=target.label(),
                    attempt=attempt,
                    error=type(exc).__name__,
                )

    async def _sample_once(self, target: Target, value: str) -> Sample | None:
        """Timed request guarded by the request semaphore; None when the sample was lost."""
        async with self._requests:
            try:
                sample = await self._request_with_retry(target, value)
            except TargetError:
                return None
        await self._pause()
        return sample

    async def measure_arm(self, target: Target, value: str, count: int) -> list[float]:
        """Take count measurements of a single value (used by tests and the replay path)."""
        if count < 1:
            raise InvalidRequest("count must be at least 1")
        values: list[float] = []
        for _ in range(count):
            sample = await self._sample_once(target, value)
            if sample is not None:
                values.append(sample.elapsed_ms)
        return values

    async def measure_probe(
        self, target: Target, probe: Probe, sampler: AdaptiveSampler
    ) -> TimingMeasurement:
        """Drive one adaptive sampler against one payload with interleaved arms."""
        baseline: list[float] = []
        probe_samples: list[float] = []
        requests = 0
        failures = 0
        started = time.perf_counter()
        while True:
            size = sampler.next_batch_size()
            if size == 0:
                break
            batch_baseline: list[float] = []
            batch_probe: list[float] = []
            for _ in range(size):
                base_sample = await self._sample_once(target, target.baseline_value)
                requests += 1
                probe_sample = await self._sample_once(target, probe.payload)
                requests += 1
                if base_sample is None:
                    failures += 1
                else:
                    baseline.append(base_sample.elapsed_ms)
                    batch_baseline.append(base_sample.elapsed_ms)
                if probe_sample is None:
                    failures += 1
                else:
                    probe_samples.append(probe_sample.elapsed_ms)
                    batch_probe.append(probe_sample.elapsed_ms)
            conclusion = sampler.add_batch(batch_baseline, batch_probe)
            if conclusion is not None:
                break
        conclusion = sampler.finish()
        elapsed = time.perf_counter() - started
        log_event(
            LOGGER,
            "probe.timing",
            url=target.label(),
            probe_id=probe.probe_id,
            deliberate=conclusion.deliberate,
            p_value=conclusion.p_value,
            effect_ms=round(conclusion.effect_ms, 3),
            samples=conclusion.samples_used,
            reason=conclusion.reason,
        )
        return TimingMeasurement(
            probe=probe,
            baseline=tuple(baseline),
            probe_samples=tuple(probe_samples),
            conclusion=conclusion,
            requests=requests,
            failures=failures,
            elapsed_s=elapsed,
        )

    async def measure_structure(self, target: Target, probe: Probe) -> StructureMeasurement:
        """Fetch baseline and probe responses once and compare their structure."""
        async with self._requests:
            base = await self._request_with_retry(target, target.baseline_value)
            prob = await self._request_with_retry(target, probe.payload)
        await self._pause()
        profile = structural_difference(
            base.body,
            prob.body,
            ignore_values=(target.baseline_value, probe.payload),
        )
        log_event(
            LOGGER,
            "probe.structure",
            url=target.label(),
            probe_id=probe.probe_id,
            verdict=profile.verdict,
            jaccard=round(profile.jaccard, 4),
            lev_ratio=round(profile.lev_ratio, 4),
        )
        return StructureMeasurement(
            probe=probe,
            profile=profile,
            baseline_status=base.status_code,
            probe_status=prob.status_code,
            baseline_bytes=base.body_bytes,
            probe_bytes=prob.body_bytes,
        )

    async def scan(
        self,
        target: Target,
        plan: ProbePlan,
        *,
        mode: str = "timing",
        samples: int = 60,
        alpha: float = 0.001,
        min_effect_ms: float = 2.0,
        progress: ProgressCallback | None = None,
    ) -> ScanOutcome:
        """Probe every payload in the plan and return the raw measurements."""
        if mode not in {"timing", "boolean", "both"}:
            raise InvalidRequest("mode must be 'timing', 'boolean' or 'both'")
        if samples < 4:
            raise InvalidRequest("samples must be at least 4")
        if not 0.0 < alpha < 1.0:
            raise InvalidRequest("alpha must be in (0, 1)")
        if len(plan) == 0:
            raise InvalidRequest("the probe plan is empty")

        timing: list[TimingMeasurement] = []
        structure: list[StructureMeasurement] = []
        counter = {"done": 0}
        total = len(plan)
        started = time.perf_counter()
        workers = asyncio.Semaphore(self.concurrency)
        lock = asyncio.Lock()

        async def run_probe(probe: Probe) -> None:
            async with workers:
                if mode in {"timing", "both"}:
                    sampler = AdaptiveSampler(
                        alpha=alpha,
                        min_effect_ms=min_effect_ms,
                        max_samples=samples,
                    )
                    timing.append(await self.measure_probe(target, probe, sampler))
                if mode in {"boolean", "both"}:
                    structure.append(await self.measure_structure(target, probe))
                async with lock:
                    counter["done"] += 1
                    done = counter["done"]
                if progress is not None:
                    progress(done, total, probe)

        await asyncio.gather(*(run_probe(probe) for probe in plan))
        duration = time.perf_counter() - started
        order = {probe.probe_id: index for index, probe in enumerate(plan)}
        timing.sort(key=lambda item: order[item.probe.probe_id])
        structure.sort(key=lambda item: order[item.probe.probe_id])
        requests = sum(item.requests for item in timing) + 2 * len(structure)
        failures = sum(item.failures for item in timing)
        return ScanOutcome(
            timing=tuple(timing),
            structure=tuple(structure),
            requests=requests,
            failures=failures,
            duration_s=duration,
        )


def summarise_samples(values: Sequence[float]) -> dict[str, float]:
    """Small helper used by the CLI to print an arm without importing statistics."""
    if not values:
        return {"count": 0.0, "min": 0.0, "max": 0.0, "mean": 0.0}
    total = float(len(values))
    return {
        "count": total,
        "min": min(values),
        "max": max(values),
        "mean": sum(values) / total,
    }
