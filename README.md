# blind-sql-differential-oracle

A black-box QA instrument that decides whether an HTTP endpoint leaks information through
**conditional response timing** or through **tiny structural differences** in the bodies it returns
for parameterised probes.

Timing attacks are easy to claim and hard to prove. One slow response proves nothing: schedulers,
garbage collection, connection reuse and CDN jitter all produce outliers larger than the delay you
are looking for. This tool treats the question as a hypothesis test. It interleaves baseline and
probe requests, trims outliers symmetrically, applies Welch's unequal-variance t-test, corrects for
the number of interim looks it took, and reports a confidence interval instead of a yes/no guess.

It also covers the second blind channel: a payload whose predicate is true often changes the page
in one character ("Valid" vs "Invalid") while rotating CSRF tokens and timestamps change everything.
The structural differential masks the volatile parts and compares token multisets.

---

## The problem it solves

A security team wants to answer three questions about an endpoint they own:

1. Does a boolean predicate smuggled through a parameter change the **response time**?
2. Does it change the **response structure**, even by a single character?
3. How many requests does it take to be sure, and what is the false positive rate?

The engine answers all three with numbers that survive review: a t-statistic, a p-value, a corrected
threshold, an effect size in milliseconds, a 95% confidence interval, and a SARIF artefact that a CI
job can archive.

---

## Architecture

```mermaid
flowchart LR
  CLI["cli.py scan / replay"] --> PLAN["oracle/probe_plan.py<br/>templates x encodings"]
  PLAN --> RUNNER["oracle/runner.py<br/>interleaved prober"]
  RUNNER -- "A, B, A, B..." --> TARGET[("HTTP target")]
  RUNNER --> STATS["oracle/stats_engine.py<br/>trim, Welch, effect, CI"]
  RUNNER --> DIFF["oracle/boolean_diff.py<br/>normalise + token diff"]
  STATS --> REPORT["oracle/report.py<br/>JSON + SARIF"]
  DIFF --> REPORT
  REPORT --> FILE[("scan-report.json")]
  WEB["web/ React console"] --> API["server/app.py"]
  API --> SERVICE["server/service.py"]
  SERVICE --> RUNNER
  SERVICE --> STORE[("SQLite<br/>scans + samples")]
  SERVICE --> REPORT
  SANDBOX["sandbox/vuln_app.py<br/>vulnerable by design"] -. "loopback only" .-> RUNNER
```

The control plane never blocks on a scan: `POST /api/scans` persists the request, schedules an
`asyncio` task, and the console polls `GET /api/scans/{id}` until the status leaves `running`.
Raw timings are written to SQLite per payload and arm, which is what feeds the violin plot and the
confidence curve.

---

## Statistical design

### Interleaving

For each payload the runner sends baseline, probe, baseline, probe, ... inside a batch. Drift in
target load over the scan is therefore shared by both arms instead of being attributed to the
payload. One `httpx.AsyncClient` with keep-alive is reused for the whole scan, because a fresh TCP
handshake would add a few milliseconds to whichever arm happened to need it.

### Symmetric trimming

Each arm is sorted and `k = floor(trim * n)` values are dropped from both tails, with `trim = 0.1`
by default. A single 400 ms scheduler hiccup cannot dominate a 40 ms signal, and the trimming is
applied identically to both arms so it cannot bias the difference. `trim >= 0.5` is refused.

### Welch's t-test

With `ma`, `mb` the trimmed means, `va`, `vb` the unbiased variances and `na`, `nb` the counts:

```
t  = (ma - mb) / sqrt(va/na + vb/nb)
df = (va/na + vb/nb)^2 / ( (va/na)^2/(na-1) + (vb/nb)^2/(nb-1) )
```

The two-sided p-value uses the exact identity

```
P(|T_df| > t) = I_{df/(df+t^2)}(df/2, 1/2)
```

where `I_x(a, b)` is the regularised incomplete beta function. The module ships a hand written
`I_x` (modified Lentz continued fraction plus the symmetry switch) and uses SciPy when it is
installed. The test suite asserts that the fallback agrees with `scipy.stats.t.sf` to 1e-9 on fixed
vectors, so the p-values do not change when SciPy is absent.

A worked check, also in `tests/test_stats_engine.py`:

| quantity | baseline arm | probe arm |
| --- | --- | --- |
| n | 8 | 8 |
| mean (ms) | 10.325 | 12.100 |
| variance | 0.222 | 0.097 |
| t | -8.8849 | |
| df | 12.1394 | |
| two-sided p | 1.1613e-06 | |

### Effect size

```
d = (ma - mb) / sqrt( ((na-1)va + (nb-1)vb) / (na + nb - 2) )
```

with the usual buckets: `|d| < 0.2` negligible, `< 0.5` small, `< 0.8` medium, otherwise large.
The engine reports the raw millisecond difference as the primary number, because "42 ms slower" is
what an on-call engineer can act on; Cohen's d is there to say how cleanly the distributions separate.

### Adaptive sampling without an inflated alpha

The sampler starts with 10 samples per arm and adds batches of 10 until it can decide or reaches
`max_samples` (default 120). Stopping the first time `p < alpha` inflates the false positive rate:
that is a sequential test with no alpha spending, and with 12 looks at `alpha = 0.001` the
family-wise error is roughly `1 - (1 - 0.001)^12`, about 1.2%, twelve times the advertised budget.

The number of looks is fixed in advance by the three knobs, so a Bonferroni correction over the
planned looks is exact and cheap:

```
L          = 1 + ceil((max_samples - initial_samples) / batch)
alpha_adj  = alpha / L
deliberate = (p <= alpha_adj) and (effect_ms >= min_effect_ms)
```

With the defaults that is `L = 12` and `alpha_adj = 8.33e-05`. The correction is asserted in
`tests/test_stats_engine.py::test_adaptive_sampler_applies_a_bonferroni_correction`.

### Decision vocabulary

| reason | meaning |
| --- | --- |
| `significant` | p below the corrected threshold **and** the delay exceeds `min_effect_ms` |
| `effect_too_small` | the test was significant but the delay is below the threshold you care about |
| `sample_cap` | the sample budget ran out without significance |
| `insufficient_data` | fewer than three usable samples per arm (target unreachable) |

The null calibration is a first-class feature, not a claim:

```bash
python cli.py calibrate --trials 100 --max-samples 60 --min-effect-ms 10
```

draws both arms from the same log-normal law (median 10 ms, log-sigma 0.9, a right tail beyond
100 ms) and runs the full adaptive procedure on each trial. On the fixed seed used by the test suite
this reports **0 false positives in 100 trials**, and the suite fails if the count exceeds 5.

---

## Structural differential design

`normalise_html` parses the body with `html.parser`, drops comments, skips `script`/`style`
bodies, and replaces volatile values with a marker: ISO timestamps, UUIDs, hex identifiers of 12+
characters, long numeric counters, and the values of `csrf`, `nonce`, `token`, `session` and
`request_id` attributes (`name="csrf_token" value="..."` is masked even though the attribute is
called `value`). `normalise_json` does the same recursively and sorts keys, so key order never
matters.

Two comparisons are reported:

```
jaccard(a, b) = sum(min(count_a, count_b)) / sum(max(count_a, count_b))
lev_ratio     = 1 - levenshtein(text_a, text_b) / max(len(text_a), len(text_b))
```

The verdict is `changed` when `lev_ratio < 0.995`, or `jaccard < 0.98`, or when a token that is
not volatile was added or removed. That last clause is what catches the one-character case:
"Invalid" vs "Valid" leaves the edit ratio above 0.995 on a long page but removes the token
`w:invalid` and adds `w:valid`. The Levenshtein implementation is the iterative two-row variant
with an early exit on `max_distance`, which keeps it linear for unrelated pages.

Payload echo is suppressed before tokenising: `structural_difference(..., ignore_values=(payload,
baseline_value))` masks both the injected value and its benign counterpart, so a search page that
prints the query back does not look changed on every single probe. Values shorter than three
characters are skipped, because masking "1" would rewrite unrelated counters all over the page.

---

## Quickstart

Requirements: Python 3.11+, Node 20+. No Docker required for development or tests.

```bash
git clone https://github.com/Aria-Abbasi/blind-sql-differential-oracle
cd blind-sql-differential-oracle

make install            # .venv, Python deps, web deps, web bundle
                        # after this every make target uses .venv/bin/python
cp .env.example .env    # optional; every value has a default, .env is read automatically
echo "ALLOW_SANDBOX=1" >> .env

make run                # terminal 1: control plane on 127.0.0.1:8080
# open http://127.0.0.1:8080
```

The console starts with an empty history. Click **Start sandbox**, then **Run scan**. The seeded
false predicate carries a 60 ms injected delay (`SANDBOX_DELAY_MS`) on top of a 12 ms baseline and
is confirmed in about ten requests per arm; the true predicate stays flat. `ALLOW_SANDBOX=1` in
`.env` is what enables the start button; the compose file sets it for you. Prefer to run the
target yourself? `make sandbox` starts the same app in a separate terminal so you can scan
`http://127.0.0.1:8099` directly.

The same scan from the command line, without the control plane:

```bash
.venv/bin/python cli.py scan \
  --url http://127.0.0.1:8099/search \
  --param q --mode both --samples 40 --alpha 0.001 --min-effect-ms 10 \
  --templates and_true,nested_predicate --encodings raw,url \
  --out scan-report.json

.venv/bin/python cli.py report --input scan-report.json --format text
.venv/bin/python cli.py report --input scan-report.json --format sarif --out scan.sarif.json
.venv/bin/python cli.py replay --input scan-report.json   # re-probes and diffs the verdicts
```

Against a target you want to check with your own payloads:

```bash
.venv/bin/python cli.py scan --url https://staging.example.test/search \
  --payload "' AND 1=1 -- " --payload "' AND 1=2 -- " --mode both --out custom.json
```

---

## Environment variables

Every variable is read by `oracle/config.py`; `.env.example` documents the same set and a test
asserts the two stay in sync.

| variable | default | purpose |
| --- | --- | --- |
| `ORACLE_DB_PATH` | `var/oracle.sqlite3` | SQLite file for scans, samples and reports |
| `ORACLE_HOST` | `127.0.0.1` | bind address for `cli.py serve` |
| `ORACLE_PORT` | `8080` | bind port for the control plane |
| `ORACLE_LOG_LEVEL` | `INFO` | root log level |
| `ORACLE_LOG_FORMAT` | `text` | `text` or one JSON object per record |
| `ORACLE_CORS_ORIGINS` | `http://127.0.0.1:5173,http://localhost:5173` | allowed browser origins |
| `ALLOW_SANDBOX` | `0` | enables `POST /api/sandbox/start` |
| `ORACLE_REQUEST_TIMEOUT_S` | `5.0` | per request timeout; never retried |
| `ORACLE_MAX_RETRIES` | `2` | retries for transport errors only |
| `ORACLE_CONCURRENCY` | `4` | in-flight request semaphore |
| `ORACLE_INTER_REQUEST_DELAY_MS` | `0` | pause between requests |
| `ORACLE_USER_AGENT` | `blind-sql-differential-oracle/1.0` | probe user agent |
| `SANDBOX_DB_PATH` | `var/sandbox.sqlite3` | fixture database of the sandbox |
| `SANDBOX_HOST` | `127.0.0.1` | sandbox bind address |
| `SANDBOX_PORT` | `8099` | sandbox port |
| `SANDBOX_DELAY_MS` | `60` | extra delay when the injected predicate is true |
| `SANDBOX_BASE_DELAY_MS` | `12` | unconditional processing time of `/search` |
| `SANDBOX_SEED` | `20230214` | seed for the deterministic 50 user fixture |

---

## HTTP API

| method | path | purpose |
| --- | --- | --- |
| `GET` | `/api/health` | version and sandbox availability |
| `GET` | `/api/templates` | template and encoding catalogue plus defaults |
| `POST` | `/api/scans` | validate, persist and schedule a scan |
| `GET` | `/api/scans` | paginated scan history |
| `GET` | `/api/scans/{id}` | status, progress and the finished report |
| `GET` | `/api/scans/{id}/distributions` | raw samples per arm plus the interim-look curve |
| `GET` | `/api/report/{id}.json` | report download, `?format=sarif` for SARIF 2.1.0 |
| `GET` | `/api/sandbox` | sandbox supervisor state |
| `POST` | `/api/sandbox/start` | start the local target when `ALLOW_SANDBOX=1` |
| `POST` | `/api/sandbox/stop` | stop it |

Errors are structured: `{"error": {"code": "validation_error", "message": "...", "details": {...}}}`.
Domain errors carry a stable code (`invalid_request`, `plan_error`, `target_error`, `not_found`,
`sandbox_error`) and the HTTP status that matches them.

### The vulnerable sandbox

`sandbox/vuln_app.py` is a real FastAPI + SQLite application seeded with 50 users, a `secrets`
table and three endpoints. `/search?q=` sleeps 12 ms on every request and an extra
`SANDBOX_DELAY_MS` when the injected predicate evaluates to true; `/user?id=` returns the admin
record only when the injected predicate is true, and a 404 body otherwise. Volatile CSRF tokens,
request ids and timestamps are emitted on purpose so the structural differential has something real
to mask.

It is vulnerable by design and **never** interpolates caller input into SQL: it parses the predicate
with a small recursive-descent evaluator (`sandbox/sql_evaluator.py`) and then runs parameterised
queries whose shape depends on the result. The vulnerability is observable to a client; it is not a
way to escape the database. The app binds to `127.0.0.1`, sets no docs routes and answers with an
`X-Sandbox-Profile: vulnerable-by-design` header.

---

## Security

- **Authorisation first.** Only probe systems you own or have written permission to test. The README,
  the CLI and the console all say so; that is not decoration, timing probes are indistinguishable
  from application-level scanning in the target's logs.
- **Blast radius.** Payloads are boolean predicates. The tool never sends DROP, INSERT, UPDATE,
  stacked queries or time-based functions such as pg_sleep; the delay has to be intrinsic to the
  application, which is exactly what a blind injection gives you.
- **Loopback by default.** The control plane and the sandbox bind to `127.0.0.1`. The sandbox
  launcher is disabled unless `ALLOW_SANDBOX=1`, so a deployed control plane does not hand out a
  vulnerable application.
- **URL validation is structural, not an SSRF boundary.** The control plane rejects non-HTTP schemes,
  embedded credentials, whitespace and control characters, but it will probe whatever host you give
  it. Treat it as a local operator tool; do not expose it to the internet without an authenticating
  proxy in front.
- **Proxy handling.** The prober builds its client with `trust_env=False`. Routing a loopback probe
  through an ambient `HTTP_PROXY` both breaks local targets and adds the proxy's own latency to the
  distribution being measured.
- **Logs.** Structured events carry the target URL with the query string removed
  (`oracle/logging_utils.redact_url`), the probe id and aggregate statistics. Payload bodies are
  never logged at INFO, and no credentials are ever stored.
- **SQL.** The sandbox uses parameterised statements everywhere; the control plane stores JSON blobs
  in SQLite through bound parameters. There is no string-formatted SQL in the repository.

---

## Performance trade-offs

**Sample budget vs confidence.** Twenty samples per arm detects a 40 ms shift against roughly 10 ms
of jitter in about ten requests per arm; a 2 ms shift needs the full 120 sample budget and still may
not clear `min_effect_ms`. The cap is a deliberate ceiling: at `concurrency = 1` and a 40 ms
delay, 120 samples per arm is about ten seconds per payload. The CLI defaults to `concurrency 1`
because strict A/B alternation is the cleanest timing signal; the API defaults to 4 workers and the
README states the noise it adds.

**HTTP/1.1 keep-alive, not HTTP/2.** HTTP/2 multiplexing would put several probes on one connection
and let the server's stream scheduling blur the per-request latency. The runner pins HTTP/1.1 with a
single keep-alive client for the same reason it interleaves: the measurement is only meaningful if
both arms see the same transport.

**Clock and scheduler noise.** `time.perf_counter()` is monotonic and has sub-microsecond
resolution, but `asyncio.sleep` in the sandbox has ~1 ms granularity and a loaded CI box can still
produce outliers. Trimming plus the heavy-tail false positive calibration (log-sigma 0.9) are the
mitigation; a fixed threshold is what produces the false positives this tool exists to avoid.

**Timeout policy.** Only transport errors are retried (connect, read, protocol), with exponential
backoff and at most two attempts. A slow response is never retried: it is the signal, and retrying it
would censor the right tail of exactly the distribution being measured.

**Storage.** SQLite in WAL mode, one short-lived connection per operation, a busy timeout and a
process-wide lock around writes. A scan writes one row per payload plus `2n` sample rows, so a
120-sample scan is a few hundred tiny inserts, not a bulk import.

---

## Tests

```bash
make test                                   # pytest + vitest
make lint                                   # ruff + tsc --noEmit
make check                                  # lint then test, one command

# or directly, with any interpreter that has the dependencies:
python -m pytest -q                          # 128 tests, about 4 s
cd web && npx tsc --noEmit && npx vitest run # 19 tests
```

What the Python suite covers:

| file | coverage |
| --- | --- |
| `tests/test_stats_engine.py` | hand-computed Welch vector, SciPy agreement of the beta fallback, trimming edges, Cohen's d, Bonferroni, early stop, sample cap, confidence curve |
| `tests/test_false_positive.py` | 100 seeded null trials, 20 seeded true-shift trials and repeatability |
| `tests/test_boolean_diff.py` | CSRF rotation, timestamps and UUIDs, one-character difference, JSON canonicalisation, Levenshtein, Jaccard, echoed payloads |
| `tests/test_probe_plan.py` | pair completeness, fingerprint stability, encodings, max_probes, validation errors |
| `tests/test_runner.py` | retry on transport errors, no retry on timeouts, dropped sample accounting, structure measurement, URL validation |
| `tests/test_sandbox.py` | predicate evaluator semantics, both vulnerable endpoints, deterministic seeding |
| `tests/test_integration.py` | real delay detection, sub-threshold rejection, both boolean channels, report schema |
| `tests/test_api.py` | scan lifecycle through the control plane, distributions, downloads, SARIF, validation errors, sandbox start and stop on a real port |
| `tests/test_store.py` | persistence, idempotent sample writes, pagination, cascade delete |
| `tests/test_report.py` | verdict combination, SARIF structure, text rendering, curl reproduction |
| `tests/test_config.py` | defaults, overrides, invalid values, dotenv parsing and `.env.example` parity |
| `tests/test_hardening.py` | bounded edit distance, header allowlist, credential redaction at the persistence boundary |

Everything runs offline: the integration tests drive the sandbox through an in-process ASGI
transport, timings use 1-2 ms base delays, and the only socket the suite opens is the sandbox
supervisor test, which binds an ephemeral loopback port.

---

## Repository layout

```
oracle/
  stats_engine.py   trimming, Welch, incomplete beta, effect size, adaptive sampler, calibration
  boolean_diff.py   HTML/JSON normalisation, Jaccard, Levenshtein, verdict
  probe_plan.py     templates, encodings, reproducible plan fingerprints
  runner.py         async prober, interleaving, semaphore, retries, structure capture
  report.py         pydantic report model, SARIF renderer, curl reproduction
  store.py          SQLite schema migration, scans, samples, reports
  config.py         environment driven settings
  errors.py         typed errors with HTTP status and machine readable codes
  logging_utils.py  JSON/text formatters and URL redaction
sandbox/
  sql_evaluator.py  safe recursive-descent boolean predicate evaluator
  vuln_app.py       deliberately vulnerable FastAPI + SQLite target
server/
  app.py            FastAPI control plane and exception handlers
  service.py        scan orchestration, background tasks, distributions
  models.py         request validation and response models
  sandbox_control.py uvicorn supervisor thread for the sandbox
cli.py              typer commands: scan, report, replay, templates, calibrate, sandbox, serve
web/                React 18 + Vite console (Canvas violin plot and confidence curve)
tests/              pytest suite, no network access required
```

---

## Limits worth knowing

- A target that rewrites the payload into a different encoding before echoing it can still look
  structurally changed; echo suppression only masks the values you passed in.
- Timing detection assumes the injected delay is comparable to or larger than the jitter. On a busy
  shared host with 100 ms noise, a 10 ms leak is not recoverable in a few hundred requests, and the
  report says so (`effect_too_small` or `sample_cap`).
- The Bonferroni correction over planned looks is conservative. A proper alpha-spending function or a
  group-sequential design would find smaller effects with the same budget; the simple correction is
  used because it is auditable in one line.
- The sandbox is a teaching target. It models the two side channels, not a full application, so its
  response bodies are intentionally small.

## Licence

MIT, see [LICENSE](LICENSE). Copyright (c) 2023 Aria Abbasi.
