"""Shared fixtures. Async tests are driven with asyncio.run, so no plugin is required."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine
from pathlib import Path
from typing import Any

import httpx
import pytest

from oracle.config import Settings
from oracle.runner import TimingRunner
from oracle.store import ScanStore
from sandbox.vuln_app import create_app as create_sandbox_app
from server.app import create_app as create_control_app
from server.sandbox_control import SandboxSupervisor

SANDBOX_DELAY_MS = 40.0
SANDBOX_BASE_DELAY_MS = 1.0


@pytest.fixture()
def sandbox_app(tmp_path: Path):
    """The deliberately vulnerable target, seeded into a temporary database."""
    return create_sandbox_app(
        db_path=tmp_path / "sandbox.sqlite3",
        base_delay_ms=SANDBOX_BASE_DELAY_MS,
        delay_ms=SANDBOX_DELAY_MS,
    )


@pytest.fixture()
def sandbox_transport(sandbox_app) -> httpx.ASGITransport:
    return httpx.ASGITransport(app=sandbox_app)


@pytest.fixture()
def runner_factory(sandbox_transport: httpx.ASGITransport) -> Callable[[], TimingRunner]:
    """TimingRunner bound to the in-process sandbox over ASGI."""

    def factory() -> TimingRunner:
        client = httpx.AsyncClient(
            transport=sandbox_transport,
            base_url="http://sandbox",
            timeout=15.0,
        )
        return TimingRunner(
            client=client,
            owns_client=True,
            concurrency=1,
            timeout_s=15.0,
        )

    return factory


@pytest.fixture()
def control_app(tmp_path: Path, runner_factory: Callable[[], TimingRunner]):
    """Control plane wired to a temporary store and to the in-process sandbox."""
    settings = Settings(
        db_path=str(tmp_path / "oracle.sqlite3"),
        sandbox_db_path=str(tmp_path / "sandbox.sqlite3"),
        allow_sandbox=False,
        request_timeout_s=15.0,
    )
    settings.validate()
    supervisor = SandboxSupervisor(
        allow=False,
        db_path=tmp_path / "sandbox.sqlite3",
        base_delay_ms=SANDBOX_BASE_DELAY_MS,
        delay_ms=SANDBOX_DELAY_MS,
    )
    return create_control_app(
        settings=settings,
        store=ScanStore(tmp_path / "oracle.sqlite3"),
        runner_factory=runner_factory,
        supervisor=supervisor,
    )


@pytest.fixture()
def sandbox_control_app(tmp_path: Path, runner_factory: Callable[[], TimingRunner]):
    """Control plane with sandbox control enabled (the supervisor binds a real port)."""
    settings = Settings(
        db_path=str(tmp_path / "oracle.sqlite3"),
        sandbox_db_path=str(tmp_path / "sandbox.sqlite3"),
        allow_sandbox=True,
        request_timeout_s=15.0,
    )
    settings.validate()
    supervisor = SandboxSupervisor(
        allow=True,
        db_path=tmp_path / "sandbox.sqlite3",
        base_delay_ms=SANDBOX_BASE_DELAY_MS,
        delay_ms=SANDBOX_DELAY_MS,
    )
    return create_control_app(
        settings=settings,
        store=ScanStore(tmp_path / "oracle.sqlite3"),
        runner_factory=runner_factory,
        supervisor=supervisor,
    )


@pytest.fixture()
def api_call() -> Callable[..., Any]:
    """Run a coroutine handler against an app with its lifespan active."""

    def run(app, handler: Callable[[httpx.AsyncClient], Coroutine[Any, Any, Any]]) -> Any:
        async def scenario() -> Any:
            async with app.router.lifespan_context(app):
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://control", timeout=30.0
                ) as client:
                    return await handler(client)

        return asyncio.run(scenario())

    return run


@pytest.fixture()
def run_async() -> Callable[..., Any]:
    """Run a coroutine in a fresh event loop."""

    def run(coro: Coroutine[Any, Any, Any]) -> Any:
        return asyncio.run(coro)

    return run
