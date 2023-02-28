"""Command line interface for the blind SQL differential oracle.

Commands:
    scan       probe a target and write a JSON report
    report     re-render an existing report as text, JSON or SARIF
    replay     re-run the payloads of a report and compare the verdicts
    templates  list the built-in templates and encodings
    calibrate  estimate the false positive rate on synthetic jitter
    sandbox    run the deliberately vulnerable local target
    serve      run the HTTP control plane
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from oracle import __version__
from oracle.config import Settings
from oracle.errors import OracleError
from oracle.logging_utils import configure_logging, redact_url
from oracle.probe_plan import (
    ENCODINGS,
    Probe,
    ProbePlan,
    build_plan,
    encoding_catalogue,
    plan_from_payloads,
    template_catalogue,
)
from oracle.report import ScanConfig, ScanReport, build_report
from oracle.runner import Target, TimingRunner
from oracle.stats_engine import HAVE_SCIPY, null_calibration

VALID_MODES = ("timing", "boolean", "both")
VALID_FORMATS = ("text", "json", "sarif")

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Statistical timing and boolean side-channel verification for HTTP targets.",
)
console = Console()
err_console = Console(stderr=True)


def _csv(value: str) -> list[str]:
    return [part.strip() for part in value.split(",") if part.strip()]


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise typer.BadParameter(message)


def _load_report(path: Path) -> ScanReport:
    if not path.is_file():
        err_console.print(f"[red]report not found[/red]: {path}")
        raise typer.Exit(code=2)
    try:
        return ScanReport.model_validate_json(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        err_console.print(f"[red]invalid report[/red]: {exc}")
        raise typer.Exit(code=2) from exc


def _render_scan_table(report: ScanReport) -> Table:
    table = Table(title=f"scan {report.scan_id[:12]}  {redact_url(report.target_url)}")
    table.add_column("probe", overflow="fold", max_width=46)
    table.add_column("signal")
    table.add_column("verdict")
    table.add_column("p-value", justify="right")
    table.add_column("effect ms", justify="right")
    table.add_column("95% CI", justify="right")
    for payload in report.payloads:
        if payload.timing is not None:
            signal = "timing"
            p_value = f"{payload.timing.p_value:.3g}"
            effect = f"{payload.timing.effect_ms:+.2f}"
            interval = f"{payload.timing.ci95[0]:+.1f}..{payload.timing.ci95[1]:+.1f}"
        elif payload.structure is not None:
            signal = "boolean"
            p_value = "-"
            effect = "-"
            interval = "-"
        else:
            signal = "-"
            p_value = "-"
            effect = "-"
            interval = "-"
        table.add_row(payload.probe_id, signal, payload.verdict, p_value, effect, interval)
    return table


def _print_report(report: ScanReport) -> None:
    console.print(_render_scan_table(report))
    summary = report.summary
    console.print(
        f"verdict [bold]{summary.verdict}[/bold]  payloads {summary.payload_count}  "
        f"timing leaks {summary.timing_leaks}  structural leaks {summary.structural_leaks}  "
        f"clean {summary.clean}"
    )
    console.print(
        f"requests {summary.requests}  failures {summary.failures}  "
        f"duration {summary.duration_s:.2f}s  rate {summary.requests_per_second:.1f} req/s"
    )
    console.print(f"reproduce: [dim]{report.reproduction}[/dim]")


async def _execute_scan(
    runner: TimingRunner,
    target: Target,
    plan: ProbePlan,
    *,
    mode: str,
    samples: int,
    alpha: float,
    min_effect_ms: float,
):
    async with runner:
        return await runner.scan(
            target,
            plan,
            mode=mode,
            samples=samples,
            alpha=alpha,
            min_effect_ms=min_effect_ms,
        )


@app.command()
def scan(
    url: str = typer.Option(
        ..., "--url", "-u", help="Target URL, e.g. http://127.0.0.1:8099/search"
    ),
    param: str = typer.Option(
        "q", "--param", help="Query or form field that receives the payload."
    ),
    method: str = typer.Option("GET", "--method", help="HTTP method: GET or POST."),
    mode: str = typer.Option(
        "both", "--mode", help="What to measure: timing, boolean or both."
    ),
    samples: int = typer.Option(40, "--samples", help="Maximum samples per arm."),
    alpha: float = typer.Option(0.001, "--alpha", help="Family-wise false positive budget."),
    min_effect_ms: float = typer.Option(
        2.0, "--min-effect-ms", help="Smallest delay worth reporting, in milliseconds."
    ),
    templates: str = typer.Option("", "--templates", help="Comma separated template names."),
    encodings: str = typer.Option("", "--encodings", help="Comma separated encoding names."),
    payload: list[str] | None = typer.Option(
        None, "--payload", help="Repeatable raw payload; replaces the generated plan."
    ),
    max_payloads: int = typer.Option(
        4, "--max-payloads", help="Even number, keeps true/false pairs."
    ),
    delay_ms: float = typer.Option(
        0.0, "--delay-ms", help="Pause between requests, in milliseconds."
    ),
    concurrency: int = typer.Option(1, "--concurrency", help="Parallel payload workers."),
    timeout_s: float = typer.Option(5.0, "--timeout-s", help="Per request timeout in seconds."),
    out: Path = typer.Option(
        Path("scan-report.json"), "--out", "-o", help="Where to write the JSON report."
    ),
    fail_on_leak: bool = typer.Option(
        False, "--fail-on-leak", help="Exit with status 1 when a leak is confirmed."
    ),
) -> None:
    """Probe a target and write a reproducible JSON report."""
    mode = mode.lower()
    _check(mode in VALID_MODES, f"mode must be one of {', '.join(VALID_MODES)}")
    _check(method.upper() in {"GET", "POST"}, "method must be GET or POST")
    _check(6 <= samples <= 400, "samples must be between 6 and 400")
    _check(0.0 < alpha < 0.5, "alpha must be between 0 and 0.5")
    _check(min_effect_ms >= 0, "min-effect-ms must be non negative")
    _check(max_payloads >= 2, "max-payloads must be at least 2")
    _check(delay_ms >= 0, "delay-ms must be non negative")
    _check(1 <= concurrency <= 16, "concurrency must be between 1 and 16")
    _check(timeout_s > 0, "timeout-s must be positive")

    settings = Settings.from_env()
    configure_logging(settings.log_level, settings.log_format)
    try:
        target = Target(url=url, method=method.upper(), param=param)
        plan = (
            plan_from_payloads(list(payload))
            if payload
            else build_plan(
                templates=_csv(templates) or None,
                encodings=_csv(encodings) or None,
                max_payloads=max_payloads,
            )
        )
    except OracleError as exc:
        err_console.print(f"[red]{exc.code}[/red]: {exc.message}")
        raise typer.Exit(code=2) from exc

    runner = TimingRunner(
        inter_request_delay_ms=delay_ms,
        timeout_s=timeout_s,
        max_retries=settings.max_retries,
        concurrency=concurrency,
        user_agent=settings.user_agent,
    )
    started = datetime.now(UTC)
    try:
        outcome = asyncio.run(
            _execute_scan(
                runner,
                target,
                plan,
                mode=mode,
                samples=samples,
                alpha=alpha,
                min_effect_ms=min_effect_ms,
            )
        )
    except OracleError as exc:
        err_console.print(f"[red]{exc.code}[/red]: {exc.message}")
        raise typer.Exit(code=2) from exc
    report = build_report(
        scan_id=datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f"),
        target=target,
        plan_fingerprint=plan.fingerprint(),
        outcome=outcome,
        config=ScanConfig(
            mode=mode,
            alpha=alpha,
            samples=samples,
            min_effect_ms=min_effect_ms,
            param=target.param,
            method=target.method,
            concurrency=concurrency,
            request_timeout_s=timeout_s,
            inter_request_delay_ms=delay_ms,
        ),
        started_at=started,
        finished_at=datetime.now(UTC),
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report.to_json() + "\n", encoding="utf-8")
    _print_report(report)
    console.print(f"report written to [bold]{out}[/bold]")
    if fail_on_leak and report.summary.verdict == "vulnerable":
        raise typer.Exit(code=1)


@app.command()
def report(
    input: Path = typer.Option(..., "--input", "-i", help="Report written by the scan command."),
    fmt: str = typer.Option("text", "--format", help="text, json or sarif."),
    out: Path | None = typer.Option(None, "--out", "-o", help="Write to a file instead of stdout."),
) -> None:
    """Render an existing report without touching the target."""
    fmt = fmt.lower()
    _check(fmt in VALID_FORMATS, f"format must be one of {', '.join(VALID_FORMATS)}")
    loaded = _load_report(input)
    if fmt == "json":
        body = loaded.to_json()
    elif fmt == "sarif":
        body = json.dumps(loaded.to_sarif(), indent=2)
    else:
        body = loaded.render_text()
    if out is None:
        typer.echo(body)
    else:
        out.write_text(body + "\n", encoding="utf-8")
        err_console.print(f"written to [bold]{out}[/bold]")


@app.command()
def replay(
    input: Path = typer.Option(..., "--input", "-i", help="Report to replay."),
    url: str = typer.Option("", "--url", help="Override the target recorded in the report."),
    samples: int = typer.Option(20, "--samples", help="Samples per arm for the replay."),
    alpha: float = typer.Option(0.001, "--alpha", help="False positive budget for the replay."),
    fail_on_regression: bool = typer.Option(
        True,
        "--fail-on-regression/--no-fail-on-regression",
        help="Exit 1 when a recorded timing leak no longer reproduces.",
    ),
) -> None:
    """Re-run the payloads of a report and compare the verdicts."""
    _check(6 <= samples <= 400, "samples must be between 6 and 400")
    _check(0.0 < alpha < 0.5, "alpha must be between 0 and 0.5")
    loaded = _load_report(input)
    target_url = url or loaded.target_url
    settings = Settings.from_env()
    configure_logging(settings.log_level, settings.log_format)
    try:
        target = Target(
            url=target_url,
            method=loaded.config.method,
            param=loaded.config.param,
        )
    except OracleError as exc:
        err_console.print(f"[red]{exc.code}[/red]: {exc.message}")
        raise typer.Exit(code=2) from exc
    probes = tuple(
        Probe(
            probe_id=item.probe_id,
            template=item.template,
            encoding=item.encoding,
            truth=item.truth,
            payload=item.payload,
        )
        for item in loaded.payloads
    )
    if not probes:
        err_console.print("[red]the report contains no payloads[/red]")
        raise typer.Exit(code=2)
    plan = ProbePlan(
        probes=probes,
        templates=tuple(sorted({item.template for item in probes})),
        encodings=tuple(sorted({item.encoding for item in probes})),
    )
    runner = TimingRunner(
        timeout_s=settings.request_timeout_s,
        max_retries=settings.max_retries,
        concurrency=1,
        user_agent=settings.user_agent,
    )
    started = datetime.now(UTC)
    try:
        outcome = asyncio.run(
            _execute_scan(
                runner,
                target,
                plan,
                mode="timing",
                samples=samples,
                alpha=alpha,
                min_effect_ms=loaded.config.min_effect_ms,
            )
        )
    except OracleError as exc:
        err_console.print(f"[red]{exc.code}[/red]: {exc.message}")
        raise typer.Exit(code=2) from exc
    fresh = build_report(
        scan_id=loaded.scan_id,
        target=target,
        plan_fingerprint=plan.fingerprint(),
        outcome=outcome,
        config=ScanConfig(
            mode="timing",
            alpha=alpha,
            samples=samples,
            min_effect_ms=loaded.config.min_effect_ms,
            param=target.param,
            method=target.method,
            concurrency=1,
            request_timeout_s=settings.request_timeout_s,
        ),
        started_at=started,
        finished_at=datetime.now(UTC),
    )
    expected = {
        item.probe_id: bool(item.timing.deliberate)
        for item in loaded.payloads
        if item.timing is not None
    }
    table = Table(title=f"replay of {input.name}")
    table.add_column("probe", overflow="fold", max_width=46)
    table.add_column("recorded")
    table.add_column("replayed")
    table.add_column("effect ms", justify="right")
    table.add_column("p-value", justify="right")
    regressions = 0
    for item in fresh.payloads:
        recorded = expected.get(item.probe_id)
        observed = bool(item.timing.deliberate) if item.timing is not None else False
        if (recorded and not observed) or recorded is None:
            regressions += 1
        effect = f"{item.timing.effect_ms:+.2f}" if item.timing else "-"
        p_value = f"{item.timing.p_value:.3g}" if item.timing else "-"
        table.add_row(
            item.probe_id,
            "leak" if recorded else "clean" if recorded is not None else "missing",
            "leak" if observed else "clean",
            effect,
            p_value,
        )
    console.print(table)
    console.print(
        f"payloads {len(fresh.payloads)}  regressions {regressions}  "
        f"requests {fresh.summary.requests}  duration {fresh.summary.duration_s:.2f}s"
    )
    if regressions and fail_on_regression:
        raise typer.Exit(code=1)


@app.command()
def templates() -> None:
    """List the built-in probe templates and encodings."""
    template_table = Table(title="probe templates")
    template_table.add_column("name")
    template_table.add_column("true payload")
    template_table.add_column("false payload")
    template_table.add_column("description", overflow="fold", max_width=48)
    for item in template_catalogue():
        template_table.add_row(
            item["name"], item["true_payload"], item["false_payload"], item["description"]
        )
    console.print(template_table)
    encoding_table = Table(title=f"encodings ({', '.join(ENCODINGS)})")
    encoding_table.add_column("name")
    encoding_table.add_column("description", overflow="fold", max_width=64)
    for item in encoding_catalogue():
        encoding_table.add_row(item["name"], item["description"])
    console.print(encoding_table)


@app.command()
def calibrate(
    trials: int = typer.Option(100, "--trials", help="Number of synthetic null trials."),
    seed: int = typer.Option(20230214, "--seed", help="Seed for the synthetic jitter."),
    max_samples: int = typer.Option(60, "--max-samples", help="Sample cap per arm."),
    min_effect_ms: float = typer.Option(10.0, "--min-effect-ms", help="Minimum reported delay."),
) -> None:
    """Estimate the false positive rate of the engine on synthetic jitter."""
    _check(trials >= 1, "trials must be at least 1")
    _check(6 <= max_samples <= 400, "max-samples must be between 6 and 400")
    result = null_calibration(
        trials=trials,
        seed=seed,
        max_samples=max_samples,
        min_effect_ms=min_effect_ms,
    )
    table = Table(title="null calibration")
    table.add_column("metric")
    table.add_column("value", justify="right")
    table.add_row("trials", str(result.trials))
    table.add_row("false positives", str(result.false_positives))
    table.add_row("rate", f"{result.rate * 100:.1f}%")
    table.add_row("alpha", f"{result.alpha}")
    table.add_row("min effect (ms)", f"{result.min_effect_ms}")
    table.add_row("sample cap", str(result.max_samples))
    table.add_row("scipy p-values", "yes" if HAVE_SCIPY else "no (beta fallback)")
    console.print(table)
    if not result.acceptable:
        err_console.print("[red]false positive rate above 5%[/red]")
        raise typer.Exit(code=1)


@app.command()
def sandbox(
    host: str = typer.Option("", "--host", help="Defaults to SANDBOX_HOST."),
    port: int = typer.Option(0, "--port", help="Defaults to SANDBOX_PORT."),
    base_delay_ms: float = typer.Option(
        -1.0, "--base-delay-ms", help="Defaults to SANDBOX_BASE_DELAY_MS."
    ),
    delay_ms: float = typer.Option(-1.0, "--delay-ms", help="Defaults to SANDBOX_DELAY_MS."),
    db: str = typer.Option("", "--db", help="Defaults to SANDBOX_DB_PATH."),
    allow_remote: bool = typer.Option(
        False,
        "--allow-remote",
        help="Permit binding the vulnerable target to a non loopback address.",
    ),
) -> None:
    """Run the deliberately vulnerable target on loopback."""
    settings = Settings.from_env()
    import uvicorn

    from sandbox.vuln_app import create_app

    resolved_host = host or settings.sandbox_host
    resolved_port = port or settings.sandbox_port
    resolved_base = settings.sandbox_base_delay_ms if base_delay_ms < 0 else base_delay_ms
    resolved_delay = settings.sandbox_delay_ms if delay_ms < 0 else delay_ms
    path = db or settings.sandbox_db_path
    if resolved_host not in {"127.0.0.1", "localhost", "::1"} and not allow_remote:
        err_console.print(
            "[bold red]refused[/bold red] the sandbox is vulnerable by design; bind it to a "
            "loopback address or pass --allow-remote if you really mean to expose it"
        )
        raise typer.Exit(code=2)
    console.print(
        f"sandbox listening on http://{resolved_host}:{resolved_port} "
        f"(base {resolved_base} ms, injected delay {resolved_delay} ms)"
    )
    uvicorn.run(
        create_app(
            db_path=path,
            base_delay_ms=resolved_base,
            delay_ms=resolved_delay,
            seed=settings.sandbox_seed,
        ),
        host=resolved_host,
        port=resolved_port,
        log_level="warning",
    )


@app.command()
def serve(
    host: str = typer.Option("", "--host", help="Defaults to ORACLE_HOST."),
    port: int = typer.Option(0, "--port", help="Defaults to ORACLE_PORT."),
) -> None:
    """Run the HTTP control plane."""
    settings = Settings.from_env()
    import uvicorn

    resolved_host = host or settings.host
    resolved_port = port or settings.port
    console.print(f"control plane listening on http://{resolved_host}:{resolved_port}")
    uvicorn.run("server.app:app", host=resolved_host, port=resolved_port, log_level="info")


@app.command()
def version() -> None:
    """Print the version of this build."""
    typer.echo(f"blind-sql-differential-oracle {__version__}")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
