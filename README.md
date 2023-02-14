# blind-sql-differential-oracle

A black-box QA instrument that decides whether an HTTP endpoint leaks information through
conditional response timing or through tiny structural differences in the bodies it returns for
parameterised probes.

Timing attacks are easy to claim and hard to prove. A single slow response proves nothing: scheduler
jitter, garbage collection, connection reuse and CDN behaviour all produce outliers larger than the
delay being tested for. The engine therefore interleaves baseline and probe requests, trims outliers
symmetrically, applies Welch's unequal-variance t-test, waits for statistical significance with
adaptive sampling, and reports a reproducible confidence interval instead of a yes/no guess.

## What is in the repository

- `oracle/` - the statistical engine, the structural differential, the probe planner and the prober
- `sandbox/` - a deliberately vulnerable FastAPI + SQLite target for end to end runs
- `server/` - the HTTP control plane that persists scans and serves the console
- `web/` - the React console with the violin plot and the confidence curve
- `tests/` - the pytest suite, offline and deterministic

## Design notes

Probes are emitted as true/false pairs: the same SQL predicate with a tautology and with a
contradiction. A timing difference between the arms, or a structural difference between the two
responses, is the signal. Volatile content (CSRF tokens, timestamps, request ids, long counters) is
masked before the comparison so a rotating token cannot be mistaken for a leak.

Only probe systems you own or have written permission to test.

## Licence

MIT, see [LICENSE](LICENSE).
