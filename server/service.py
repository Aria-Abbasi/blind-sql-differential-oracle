"""Scan orchestration: plan building, background execution, persistence, reporting."""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

from oracle.config import Settings
from oracle.errors import InvalidRequest, NotFound, OracleError
from oracle.logging_utils import log_event, redact_headers, redact_url
from oracle.probe_plan import ProbePlan, build_plan, plan_from_payloads
from oracle.report import ScanConfig, build_report
from oracle.runner import Target, TimingRunner
from oracle.stats_engine import confidence_curve
from oracle.store import (
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_QUEUED,
    STATUS_RUNNING,
    ScanStore,
)
from server.models import ScanRequest

LOGGER = logging.getLogger("oracle.service")

RunnerFactory = Callable[[], TimingRunner]


def scan_status_payload(
    scan: dict[str, Any], report: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Shape a stored scan row for the API."""
    total = int(scan["progress_total"])
    done = int(scan["progress_done"])
    percent = round(100.0 * done / total, 1) if total else 0.0
    payload: dict[str, Any] = {
        "id": scan["id"],
        "status": scan["status"],
        "target_url": scan["target_url"],
        "mode": scan["mode"],
        "created_at": scan["created_at"],
        "updated_at": scan["updated_at"],
        "progress": {"done": done, "total": total, "percent": percent},
        "error": scan["error"],
        "has_report": bool(scan["has_report"]),
        "summary": report.get("summary") if report else None,
    }
    return payload


class ScanService:
    """Runs scans in the background and answers questions about them."""

    def __init__(
        self,
        store: ScanStore,
        *,
        settings: Settings,
        runner_factory: RunnerFactory | None = None,
        supervisor: Any | None = None,
    ) -> None:
        self.store = store
        self.settings = settings
        self._runner_factory = runner_factory
        self.supervisor = supervisor
        self._tasks: dict[str, asyncio.Task[None]] = {}

    def build_runner(self, *, concurrency: int, inter_request_delay_ms: float) -> TimingRunner:
        """Build the prober for one scan.

        Tests inject a factory bound to the in-process sandbox; production builds a real client
        from the settings plus the per-request concurrency and inter-request delay.
        """
        if self._runner_factory is not None:
            return self._runner_factory()
        return TimingRunner(
            inter_request_delay_ms=inter_request_delay_ms,
            timeout_s=self.settings.request_timeout_s,
            max_retries=self.settings.max_retries,
            concurrency=concurrency,
            user_agent=self.settings.user_agent,
        )

    @property
    def active_scans(self) -> tuple[str, ...]:
        return tuple(self._tasks)

    def build_plan_for(self, request: ScanRequest) -> ProbePlan:
        if request.payloads:
            return plan_from_payloads(request.payloads)
        return build_plan(
            templates=request.templates,
            encodings=request.encodings,
            max_probes=request.max_payloads,
        )

    def build_target(self, request: ScanRequest) -> Target:
        return Target(
            url=request.target_url,
            method=request.method,
            param=request.param,
            baseline_value=request.baseline_value,
            headers=request.headers,
        )

    async def start_scan(self, request: ScanRequest) -> dict[str, Any]:
        """Validate, persist and schedule one scan."""
        plan = self.build_plan_for(request)
        target = self.build_target(request)
        scan_id = uuid.uuid4().hex
        persisted = request.model_dump(mode="json")
        persisted["headers"] = redact_headers(request.headers)
        self.store.create_scan(
            scan_id,
            target.url,
            persisted,
            mode=request.mode,
            total_payloads=len(plan),
        )
        task = asyncio.create_task(self._run_scan(scan_id, request, plan, target))
        self._tasks[scan_id] = task
        task.add_done_callback(lambda _task, key=scan_id: self._tasks.pop(key, None))
        log_event(
            LOGGER,
            "scan.created",
            scan_id=scan_id,
            target=redact_url(target.url),
            payloads=len(plan),
            mode=request.mode,
        )
        return {
            "scan_id": scan_id,
            "status": STATUS_QUEUED,
            "target_url": target.url,
            "mode": request.mode,
            "payload_count": len(plan),
            "fingerprint": plan.fingerprint(),
        }

    async def _run_scan(
        self,
        scan_id: str,
        request: ScanRequest,
        plan: ProbePlan,
        target: Target,
    ) -> None:
        started = datetime.now(UTC)
        self.store.mark_running(scan_id, len(plan))

        def progress(done: int, total: int, _probe: object) -> None:
            self.store.set_progress(scan_id, done, total)

        runner = self.build_runner(
            concurrency=request.concurrency,
            inter_request_delay_ms=request.inter_request_delay_ms,
        )
        try:
            async with runner:
                outcome = await runner.scan(
                    target,
                    plan,
                    mode=request.mode,
                    samples=request.samples,
                    alpha=request.alpha,
                    min_effect_ms=request.min_effect_ms,
                    progress=progress,
                )
            finished = datetime.now(UTC)
            config = ScanConfig(
                mode=request.mode,
                alpha=request.alpha,
                samples=request.samples,
                min_effect_ms=request.min_effect_ms,
                param=request.param,
                method=request.method,
                concurrency=request.concurrency,
                request_timeout_s=self.settings.request_timeout_s,
                inter_request_delay_ms=request.inter_request_delay_ms,
            )
            report = build_report(
                scan_id=scan_id,
                target=target,
                plan_fingerprint=plan.fingerprint(),
                outcome=outcome,
                config=config,
                started_at=started,
                finished_at=finished,
            )
            for measurement in outcome.timing:
                self.store.add_samples(
                    scan_id,
                    measurement.probe.probe_id,
                    measurement.baseline,
                    measurement.probe_samples,
                )
            self.store.mark_completed(scan_id, report.to_json())
            log_event(
                LOGGER,
                "scan.completed",
                scan_id=scan_id,
                verdict=report.summary.verdict,
                requests=report.summary.requests,
                duration_s=report.summary.duration_s,
            )
        except OracleError as exc:
            self.store.mark_failed(scan_id, exc.message)
            log_event(LOGGER, "scan.failed", level=logging.WARNING, scan_id=scan_id, error=exc.code)
        except asyncio.CancelledError:
            self.store.mark_failed(scan_id, "scan cancelled during shutdown")
            raise
        except Exception as exc:
            LOGGER.exception("scan %s crashed", scan_id)
            self.store.mark_failed(scan_id, f"scan failed: {type(exc).__name__}")

    def get_status(self, scan_id: str) -> dict[str, Any]:
        scan = self.store.get_scan(scan_id)
        report = self.store.get_report(scan_id) if scan["has_report"] else None
        return scan_status_payload(scan, report)

    def get_detail(self, scan_id: str) -> dict[str, Any]:
        scan = self.store.get_scan(scan_id)
        report = self.store.get_report(scan_id) if scan["has_report"] else None
        detail = scan_status_payload(scan, report)
        detail["report"] = report
        return detail

    def get_report(self, scan_id: str) -> dict[str, Any]:
        return self.store.get_report(scan_id)

    def list_scans(self, *, limit: int, offset: int) -> dict[str, Any]:
        items, total = self.store.list_scans(limit=limit, offset=offset)
        return {
            "items": [scan_status_payload(item) for item in items],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def distributions(self, scan_id: str) -> dict[str, Any]:
        scan = self.store.get_scan(scan_id)
        if scan["status"] != STATUS_COMPLETED and not scan["has_report"]:
            raise InvalidRequest(
                "the scan has not finished yet",
                details={"status": scan["status"]},
            )
        report = self.store.get_report(scan_id) if scan["has_report"] else None
        samples = self.store.get_samples(scan_id)
        metadata: dict[str, dict[str, Any]] = {}
        alpha_adjusted = 0.0
        if report is not None:
            for item in report.get("payloads", []):
                metadata[item["probe_id"]] = item
                timing = item.get("timing")
                if alpha_adjusted == 0.0 and isinstance(timing, dict):
                    alpha_adjusted = float(timing.get("alpha_adjusted", 0.0))
        payloads: list[dict[str, Any]] = []
        for probe_id, arms in sorted(samples.items()):
            curve = confidence_curve(arms["baseline"], arms["probe"], step=5)
            info = metadata.get(probe_id, {})
            payloads.append(
                {
                    "probe_id": probe_id,
                    "payload": info.get("payload", ""),
                    "truth": info.get("truth", True),
                    "verdict": info.get("verdict", ""),
                    "baseline": arms["baseline"],
                    "probe": arms["probe"],
                    "curve": [point.to_dict() for point in curve],
                }
            )
        return {
            "scan_id": scan_id,
            "alpha_adjusted": alpha_adjusted,
            "payloads": payloads,
        }

    async def start_sandbox(self, *, delay_ms: float | None = None) -> dict[str, Any]:
        if self.supervisor is None:
            raise NotFound("sandbox control is not configured")
        return await asyncio.to_thread(self.supervisor.start, delay_ms=delay_ms)

    async def stop_sandbox(self) -> dict[str, Any]:
        if self.supervisor is None:
            raise NotFound("sandbox control is not configured")
        return await asyncio.to_thread(self.supervisor.stop)

    def sandbox_status(self) -> dict[str, Any]:
        if self.supervisor is None:
            return {
                "allow_sandbox": False,
                "running": False,
                "url": None,
                "port": None,
                "delay_ms": None,
                "base_delay_ms": None,
            }
        return self.supervisor.status()

    async def aclose(self) -> None:
        """Cancel any scan that is still running (called on shutdown)."""
        tasks = list(self._tasks.values())
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._tasks.clear()


__all__ = [
    "STATUS_COMPLETED",
    "STATUS_FAILED",
    "STATUS_QUEUED",
    "STATUS_RUNNING",
    "ScanService",
    "scan_status_payload",
]
