"""Deliberately vulnerable target application (FastAPI + SQLite).

This module exists so the oracle can be demonstrated end to end against a target that really
is vulnerable: the response time and the result set of /search depend on a boolean predicate
smuggled through the q parameter, and /user answers differently when the injected predicate
is true.

Vulnerable by design, never exposed beyond loopback: create_app() and the CLI bind to
127.0.0.1, and both /search and /user answer with a banner and an X-Sandbox-Profile header.

The endpoint never interpolates caller input into SQL. It evaluates the boolean predicate
with sandbox.sql_evaluator and then runs parameterised queries whose shape depends on the
result, which keeps the vulnerability observable without making the host injectable.
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import json
import logging
import random
import sqlite3
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import FastAPI, Query
from fastapi.responses import HTMLResponse, JSONResponse, Response

from oracle.config import Settings
from sandbox.sql_evaluator import evaluate_probe, evaluate_user_probe

LOGGER = logging.getLogger("sandbox.vuln_app")

BANNER = "Sandbox target - vulnerable by design - loopback only"
SANDBOX_HEADER = "vulnerable-by-design"
EPOCH = datetime(2023, 2, 14, 14, 30, tzinfo=UTC)

FIRST_NAMES = (
    "Ada", "Bilal", "Cara", "Dario", "Elif", "Farid", "Greta", "Hugo", "Imani", "Jonas",
    "Kira", "Luca", "Mira", "Nadir", "Olga", "Pavel", "Quinn", "Rosa", "Samir", "Tessa",
)
LAST_NAMES = (
    "Abbasi", "Brenner", "Castillo", "Duarte", "Eriksen", "Farouk", "Gupta", "Halvorsen",
    "Ibrahim", "Jansen",
)
ROLES = ("editor", "analyst", "viewer")
PERMISSIONS = {
    "admin": ["read", "write", "delete", "admin"],
    "editor": ["read", "write"],
    "analyst": ["read", "audit"],
    "viewer": ["read"],
}
SEARCH_LIMIT = 10

_USERS_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL
)
"""

_SECRETS_SCHEMA = """
CREATE TABLE IF NOT EXISTS secrets (
    id INTEGER PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    label TEXT NOT NULL,
    value_sha256 TEXT NOT NULL
)
"""


def connect(db_path: str | Path) -> sqlite3.Connection:
    connection = sqlite3.connect(str(db_path), timeout=10.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def seed_database(db_path: str | Path, seed: int = 20230214) -> dict[str, int]:
    """Create the schema and the deterministic 50 user fixture set."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    with connect(path) as connection:
        connection.execute(_USERS_SCHEMA)
        connection.execute(_SECRETS_SCHEMA)
        users = int(connection.execute("SELECT COUNT(*) FROM users").fetchone()[0])
        if users == 0:
            rows = []
            for index in range(1, 51):
                first = FIRST_NAMES[(index * 7) % len(FIRST_NAMES)]
                last = LAST_NAMES[(index * 13) % len(LAST_NAMES)]
                role = "admin" if index == 1 else rng.choice(ROLES)
                created = EPOCH - timedelta(days=index * 3, minutes=index)
                rows.append(
                    (
                        index,
                        f"{first} {last}",
                        f"{first.lower()}.{last.lower()}{index}@sandbox.test",
                        role,
                        created.isoformat(),
                    )
                )
            connection.executemany(
                "INSERT INTO users (id, name, email, role, created_at) VALUES (?, ?, ?, ?, ?)",
                rows,
            )
        secrets_count = int(connection.execute("SELECT COUNT(*) FROM secrets").fetchone()[0])
        if secrets_count == 0:
            records = []
            for index in range(1, 4):
                digest = hashlib.sha256(f"{seed}:secret:{index}".encode()).hexdigest()
                records.append((index, index, f"api-key-{index}", digest))
            connection.executemany(
                "INSERT INTO secrets (id, owner_id, label, value_sha256) VALUES (?, ?, ?, ?)",
                records,
            )
    with connect(path) as connection:
        users = int(connection.execute("SELECT COUNT(*) FROM users").fetchone()[0])
        secrets_count = int(connection.execute("SELECT COUNT(*) FROM secrets").fetchone()[0])
    return {"users": users, "secrets": secrets_count}


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _search_users(db_path: str | Path, term: str, limit: int) -> list[sqlite3.Row]:
    with connect(db_path) as connection:
        return list(
            connection.execute(
                """
                SELECT id, name, email, role, created_at FROM users
                WHERE name LIKE ? ESCAPE '\\' OR email LIKE ? ESCAPE '\\'
                ORDER BY id LIMIT ?
                """,
                (f"%{_escape_like(term)}%", f"%{_escape_like(term)}%", limit),
            )
        )


def _all_users(db_path: str | Path) -> list[sqlite3.Row]:
    with connect(db_path) as connection:
        return list(connection.execute("SELECT id, name, email, role, created_at FROM users"))


def _user_by_id(db_path: str | Path, user_id: int) -> sqlite3.Row | None:
    with connect(db_path) as connection:
        row = connection.execute(
            "SELECT id, name, email, role, created_at FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        return row


def _csrf_token() -> str:
    return uuid.uuid4().hex


def _render_search(*, query: str, rows: list[sqlite3.Row]) -> str:
    csrf = _csrf_token()
    request_id = str(uuid.uuid4())
    issued = datetime.now(UTC).isoformat()
    if rows:
        body_rows = "\n".join(
            f"<tr><td>{row['id']}</td><td>{row['name']}</td>"
            f"<td>{row['email']}</td><td>{row['role']}</td></tr>"
            for row in rows
        )
        table = (
            "<table id='results'><thead><tr><th>id</th><th>name</th><th>email</th>"
            f"<th>role</th></tr></thead><tbody>{body_rows}</tbody></table>"
        )
    else:
        table = "<p class='empty'>No rows matched the search term.</p>"
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="request-id" content="{request_id}">
<title>Directory search</title>
</head>
<body data-sandbox="{SANDBOX_HEADER}">
<section id="banner">{BANNER}</section>
<form method="get" action="/search">
<input type="hidden" name="csrf_token" value="{csrf}">
<label for="q">Search the directory</label>
<input id="q" name="q" value="{query}" autocomplete="off">
<button type="submit">Search</button>
</form>
<p id="summary">results: {len(rows)}</p>
<table>{table}</table>
<footer><time datetime="{issued}">{issued}</time></footer>
</body>
</html>"""


def _render_user(row: sqlite3.Row | None, *, user_id: int | None, truth: bool | None) -> str:
    issued = datetime.now(UTC).isoformat()
    request_id = str(uuid.uuid4())
    if row is None or truth is False:
        return json.dumps(
            {
                "error": "no such user",
                "user_id": user_id,
                "issued_at": issued,
                "request_id": request_id,
            }
        )
    role = str(row["role"])
    return json.dumps(
        {
            "id": int(row["id"]),
            "name": row["name"],
            "email": row["email"],
            "role": role,
            "permissions": list(PERMISSIONS.get(role, ["read"])),
            "created_at": row["created_at"],
            "issued_at": issued,
            "request_id": request_id,
        }
    )


def create_app(
    *,
    db_path: str | Path | None = None,
    base_delay_ms: float = 12.0,
    delay_ms: float = 60.0,
    seed: int = 20230214,
) -> FastAPI:
    """Build the sandbox app. The database is created and seeded on construction."""
    settings = Settings.from_env()
    path = Path(db_path) if db_path is not None else Path(settings.sandbox_db_path)
    if base_delay_ms < 0 or delay_ms < 0:
        raise ValueError("base_delay_ms and delay_ms must be non negative")
    counts = seed_database(path, seed)

    app = FastAPI(
        title="Sandbox target",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.state.db_path = path
    app.state.base_delay_ms = float(base_delay_ms)
    app.state.delay_ms = float(delay_ms)
    app.state.seed = seed
    app.state.counts = counts

    async def _pause(milliseconds: float) -> None:
        if milliseconds > 0:
            await asyncio.sleep(milliseconds / 1000.0)

    def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
        headers = {"X-Sandbox-Profile": SANDBOX_HEADER, "Cache-Control": "no-store"}
        if extra:
            headers.update(extra)
        return headers

    @app.get("/healthz")
    async def healthz() -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "vulnerable": True,
                "users": app.state.counts["users"],
                "secrets": app.state.counts["secrets"],
                "base_delay_ms": app.state.base_delay_ms,
                "injected_delay_ms": app.state.delay_ms,
            },
            headers=_headers(),
        )

    @app.get("/")
    async def index() -> HTMLResponse:
        html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Sandbox target</title></head>
<body data-sandbox="{SANDBOX_HEADER}">
<section id="banner">{BANNER}</section>
<h1>Sandbox target</h1>
<p>Two endpoints reproduce the two side channels the oracle measures.</p>
<ul>
<li>GET /search?q= applies a boolean predicate to the result set and adds
{app.state.delay_ms} ms when the predicate is true.</li>
<li>GET /user?id= answers with the admin record only when the injected predicate is true.</li>
<li>GET /healthz reports the seeded fixture counts.</li>
</ul>
<p>This service is part of a test bench. It must stay on 127.0.0.1.</p>
</body></html>"""
        return HTMLResponse(html, headers=_headers())

    @app.get("/search")
    async def search(q: str = Query(default="")) -> HTMLResponse:
        started = time.perf_counter()
        if len(q) > 512:
            return HTMLResponse(
                "<p>query too long</p>", status_code=400, headers=_headers()
            )
        outcome = evaluate_probe(q)
        applied_delay = 0.0
        if outcome.truth is True:
            rows = _all_users(app.state.db_path)
            applied_delay = app.state.delay_ms
        elif outcome.truth is False:
            rows = []
        else:
            rows = _search_users(app.state.db_path, q, SEARCH_LIMIT)
        await _pause(app.state.base_delay_ms + applied_delay)
        page = _render_search(query=html.escape(q, quote=True), rows=rows)
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return HTMLResponse(
            page,
            headers=_headers(
                {
                    "X-Sandbox-Rule": outcome.rule,
                    "X-Sandbox-Delay-Ms": f"{applied_delay:.3f}",
                    "X-Sandbox-Elapsed-Ms": f"{elapsed_ms:.3f}",
                }
            ),
        )

    @app.get("/user")
    async def user(id: str = Query(default="1")) -> JSONResponse:
        user_id, truth, rule = evaluate_user_probe(id)
        row = _user_by_id(app.state.db_path, user_id) if user_id is not None else None
        body = _render_user(row, user_id=user_id, truth=truth)
        status_code = 200 if (row is not None and truth is not False) else 404
        return Response(
            content=body,
            status_code=status_code,
            media_type="application/json",
            headers=_headers({"X-Sandbox-Rule": rule}),
        )

    LOGGER.info("sandbox ready at %s with %s users", path, counts["users"])
    return app


def create_app_from_env() -> FastAPI:
    """Build the sandbox from the SANDBOX_* environment variables."""
    settings = Settings.from_env()
    return create_app(
        db_path=settings.sandbox_db_path,
        base_delay_ms=settings.sandbox_base_delay_ms,
        delay_ms=settings.sandbox_delay_ms,
        seed=settings.sandbox_seed,
    )


if __name__ == "__main__":
    import uvicorn

    from oracle.logging_utils import configure_logging

    _settings = Settings.from_env()
    configure_logging(_settings.log_level, _settings.log_format)
    uvicorn.run(
        create_app_from_env(),
        host=_settings.sandbox_host,
        port=_settings.sandbox_port,
        log_level="warning",
    )
