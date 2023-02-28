"""Supervisor for the bundled vulnerable target.

The sandbox runs in a daemon thread with its own uvicorn server on an ephemeral loopback
port. Starting it is gated behind ALLOW_SANDBOX so a deployment never exposes a vulnerable
application by accident.
"""

from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Any

import uvicorn

from oracle.errors import SandboxError
from oracle.logging_utils import log_event
from sandbox.vuln_app import create_app

LOGGER = logging.getLogger("oracle.sandbox")

START_TIMEOUT_S = 10.0
STOP_TIMEOUT_S = 10.0


class SandboxSupervisor:
    """Owns at most one sandbox server process lifetime."""

    def __init__(
        self,
        *,
        allow: bool,
        db_path: str | Path,
        base_delay_ms: float = 12.0,
        delay_ms: float = 60.0,
        seed: int = 20230214,
    ) -> None:
        self.allow = bool(allow)
        self.db_path = Path(db_path)
        self.base_delay_ms = float(base_delay_ms)
        self.delay_ms = float(delay_ms)
        self.seed = int(seed)
        # Reentrant: start()/stop() report their new state while still holding the lock.
        self._lock = threading.RLock()
        self._server: uvicorn.Server | None = None
        self._thread: threading.Thread | None = None
        self._port: int | None = None
        self._delay_ms = self.delay_ms
        self._base_delay_ms = self.base_delay_ms

    @property
    def running(self) -> bool:
        return self._server is not None and self._thread is not None

    def status(self) -> dict[str, Any]:
        """Snapshot for GET /api/sandbox."""
        with self._lock:
            running = self.running
            return {
                "allow_sandbox": self.allow,
                "running": running,
                "url": f"http://127.0.0.1:{self._port}" if running else None,
                "port": self._port if running else None,
                "delay_ms": self._delay_ms if running else None,
                "base_delay_ms": self._base_delay_ms if running else None,
            }

    def start(
        self,
        *,
        delay_ms: float | None = None,
        base_delay_ms: float | None = None,
    ) -> dict[str, Any]:
        """Start the sandbox and block until it answers on its loopback port."""
        if not self.allow:
            raise SandboxError(
                "sandbox control is disabled",
                details={"hint": "set ALLOW_SANDBOX=1 to enable POST /api/sandbox/start"},
            )
        with self._lock:
            if self.running:
                raise SandboxError("the sandbox is already running")
            delay = self.delay_ms if delay_ms is None else float(delay_ms)
            base = self.base_delay_ms if base_delay_ms is None else float(base_delay_ms)
            if delay < 0 or base < 0:
                raise SandboxError("delay_ms and base_delay_ms must be non negative")
            app = create_app(
                db_path=self.db_path,
                base_delay_ms=base,
                delay_ms=delay,
                seed=self.seed,
            )
            config = uvicorn.Config(
                app,
                host="127.0.0.1",
                port=0,
                log_level="warning",
                access_log=False,
                lifespan="on",
            )
            server = uvicorn.Server(config)
            thread = threading.Thread(target=server.run, name="sandbox-server", daemon=True)
            thread.start()
            deadline = time.monotonic() + START_TIMEOUT_S
            while not server.started:
                if not thread.is_alive():
                    raise SandboxError("the sandbox thread stopped before it was ready")
                if time.monotonic() > deadline:
                    server.should_exit = True
                    thread.join(timeout=2.0)
                    raise SandboxError("the sandbox did not become ready in time")
                time.sleep(0.02)
            sockets = server.servers[0].sockets if server.servers else []
            if not sockets:
                server.should_exit = True
                raise SandboxError("the sandbox bound no socket")
            self._server = server
            self._thread = thread
            self._port = int(sockets[0].getsockname()[1])
            self._delay_ms = delay
            self._base_delay_ms = base
            log_event(
                LOGGER,
                "sandbox.started",
                port=self._port,
                delay_ms=delay,
                base_delay_ms=base,
            )
            return self.status()

    def stop(self) -> dict[str, Any]:
        """Stop the sandbox server and wait for the thread to finish."""
        with self._lock:
            if not self.running:
                return self.status()
            server, thread = self._server, self._thread
            assert server is not None and thread is not None
            server.should_exit = True
            thread.join(timeout=STOP_TIMEOUT_S)
            alive = thread.is_alive()
            self._server = None
            self._thread = None
            self._port = None
            if alive:
                raise SandboxError("the sandbox did not stop within the timeout")
            log_event(LOGGER, "sandbox.stopped")
            return self.status()
