import { useCallback, useEffect, useMemo, useState } from "react";

import { api, describeError } from "./api";
import { ConfidenceCurve } from "./components/ConfidenceCurve";
import { CurlBlock } from "./components/CurlBlock";
import { DownloadIcon } from "./components/Icons";
import { PayloadTable } from "./components/PayloadTable";
import { EmptyState, ErrorNote, InfoNote, Pill, Spinner, StatCard } from "./components/Primitives";
import { ScanLauncher } from "./components/ScanLauncher";
import { ViolinPlot } from "./components/ViolinPlot";
import { formatDuration, formatPercent, formatRate } from "./lib/format";
import { scanLabel, scanTone, statusTone, summariseScan } from "./lib/verdict";
import type {
  Distributions,
  Health,
  ScanDetail,
  ScanRequestBody,
  ScanStatusRow,
  SandboxState,
  TemplateCatalogue,
} from "./types";

const POLL_INTERVAL_MS = 1500;

export default function App() {
  const [catalogue, setCatalogue] = useState<TemplateCatalogue | null>(null);
  const [health, setHealth] = useState<Health | null>(null);
  const [sandbox, setSandbox] = useState<SandboxState | null>(null);
  const [scans, setScans] = useState<ScanStatusRow[]>([]);
  const [activeId, setActiveId] = useState<string | null>(null);
  const [detail, setDetail] = useState<ScanDetail | null>(null);
  const [distributions, setDistributions] = useState<Distributions | null>(null);
  const [selectedProbe, setSelectedProbe] = useState<string | null>(null);
  const [targetUrl, setTargetUrl] = useState("http://127.0.0.1:8099/search");
  const [launching, setLaunching] = useState(false);
  const [sandboxBusy, setSandboxBusy] = useState(false);
  const [booting, setBooting] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const refreshList = useCallback(async (): Promise<void> => {
    const list = await api.listScans();
    setScans(list.items);
  }, []);

  useEffect(() => {
    let cancelled = false;
    void (async () => {
      try {
        const [templateCatalogue, healthState, sandboxState, list] = await Promise.all([
          api.catalogue(),
          api.health(),
          api.sandbox(),
          api.listScans(),
        ]);
        if (cancelled) {
          return;
        }
        setCatalogue(templateCatalogue);
        setHealth(healthState);
        setSandbox(sandboxState);
        setScans(list.items);
        const first = list.items[0];
        if (first !== undefined) {
          setActiveId(first.id);
        }
      } catch (cause) {
        if (!cancelled) {
          setError(describeError(cause));
        }
      } finally {
        if (!cancelled) {
          setBooting(false);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (activeId === null) {
      setDetail(null);
      setDistributions(null);
      return;
    }
    let cancelled = false;
    let timer: number | undefined;

    const poll = async (): Promise<void> => {
      try {
        const next = await api.getScan(activeId);
        if (cancelled) {
          return;
        }
        setDetail(next);
        if (next.status === "completed") {
          const payloads = await api.distributions(activeId);
          if (!cancelled) {
            setDistributions(payloads);
          }
        }
        if (next.status === "queued" || next.status === "running") {
          timer = window.setTimeout(() => {
            void poll();
          }, POLL_INTERVAL_MS);
        } else {
          await refreshList();
        }
      } catch (cause) {
        if (!cancelled) {
          setError(describeError(cause));
        }
      }
    };

    void poll();
    return () => {
      cancelled = true;
      if (timer !== undefined) {
        window.clearTimeout(timer);
      }
    };
  }, [activeId, refreshList]);

  useEffect(() => {
    if (distributions === null || distributions.payloads.length === 0) {
      return;
    }
    const first = distributions.payloads[0];
    setSelectedProbe((current) => {
      if (current !== null && distributions.payloads.some((item) => item.probe_id === current)) {
        return current;
      }
      return first === undefined ? null : first.probe_id;
    });
  }, [distributions]);

  const handleCreate = useCallback(
    async (body: ScanRequestBody): Promise<void> => {
      setLaunching(true);
      setError(null);
      setNotice(null);
      try {
        const created = await api.createScan(body);
        setDistributions(null);
        setSelectedProbe(null);
        setDetail(null);
        setActiveId(created.scan_id);
        setNotice(
          "Queued scan " +
            created.scan_id.slice(0, 8) +
            " with " +
            String(created.payload_count) +
            " payload(s).",
        );
        await refreshList();
      } catch (cause) {
        setError(describeError(cause));
      } finally {
        setLaunching(false);
      }
    },
    [refreshList],
  );

  const handleSandboxStart = useCallback(async (): Promise<void> => {
    setSandboxBusy(true);
    setError(null);
    try {
      const state = await api.startSandbox();
      setSandbox(state);
      setHealth((current) => (current === null ? current : { ...current, sandbox_running: true }));
      if (state.url !== null) {
        setTargetUrl(state.url + "/search");
        setNotice("Sandbox running on " + state.url + " with a " + String(state.delay_ms) + " ms delay.");
      }
    } catch (cause) {
      setError(describeError(cause));
    } finally {
      setSandboxBusy(false);
    }
  }, []);

  const handleSandboxStop = useCallback(async (): Promise<void> => {
    setSandboxBusy(true);
    setError(null);
    try {
      const state = await api.stopSandbox();
      setSandbox(state);
      setHealth((current) => (current === null ? current : { ...current, sandbox_running: false }));
      setNotice("Sandbox stopped.");
    } catch (cause) {
      setError(describeError(cause));
    } finally {
      setSandboxBusy(false);
    }
  }, []);

  const report = detail?.report ?? null;
  const activeDistribution = useMemo(() => {
    if (distributions === null) {
      return null;
    }
    const match = distributions.payloads.find((item) => item.probe_id === selectedProbe);
    return match ?? distributions.payloads[0] ?? null;
  }, [distributions, selectedProbe]);

  return (
    <div className="app">
      <header className="topbar">
        <div className="brand">
          <h1>Blind SQL differential oracle</h1>
          <p className="subtitle">
            Interleaved timing measurements and structural response diffs for black box endpoints.
          </p>
        </div>
        <div className="topbar-meta">
          {health !== null ? (
            <Pill tone="ok">control plane {health.version}</Pill>
          ) : (
            <Pill tone="muted">control plane offline</Pill>
          )}
          {report !== null ? (
            <>
              <a className="button ghost" href={api.reportUrl(detail?.id ?? "")} download>
                <DownloadIcon /> JSON
              </a>
              <a className="button ghost" href={api.reportUrl(detail?.id ?? "", "sarif")} download>
                <DownloadIcon /> SARIF
              </a>
            </>
          ) : null}
          <a className="button ghost" href="/api/docs" target="_blank" rel="noreferrer">
            API docs
          </a>
        </div>
      </header>

      {error !== null ? <ErrorNote message={error} /> : null}
      {notice !== null ? <InfoNote message={notice} /> : null}

      <main className="layout">
        <div className="column-main">
          <ScanLauncher
            catalogue={catalogue}
            busy={launching}
            targetUrl={targetUrl}
            onTargetUrlChange={setTargetUrl}
            onSubmit={(body) => {
              void handleCreate(body);
            }}
            sandbox={sandbox}
            sandboxBusy={sandboxBusy}
            onSandboxStart={() => {
              void handleSandboxStart();
            }}
            onSandboxStop={() => {
              void handleSandboxStop();
            }}
          />

          <section className="panel results" aria-labelledby="results-title">
            <div className="panel-head">
              <h2 id="results-title">Scan result</h2>
              {detail !== null ? (
                <Pill tone={scanTone(report?.summary.verdict)}>{scanLabel(report?.summary.verdict)}</Pill>
              ) : null}
            </div>

            {booting ? <Spinner label="Connecting to the control plane..." /> : null}

            {!booting && activeId === null ? (
              <EmptyState
                title="No scan selected"
                hint="Start the sandbox, point the launcher at it, and run a scan."
              />
            ) : null}

            {detail !== null && (detail.status === "queued" || detail.status === "running") ? (
              <div className="running">
                <Spinner label={"Scanning: " + String(detail.progress.done) + " / " + String(detail.progress.total) + " payloads"} />
                <div className="progress" aria-hidden="true">
                  <div className="progress-fill" style={{ width: formatPercent(detail.progress.percent, 1) }} />
                </div>
              </div>
            ) : null}

            {detail !== null && detail.status === "failed" ? (
              <ErrorNote message={detail.error ?? "The scan failed without a message."} />
            ) : null}

            {report !== null ? (
              <div className="report">
                <div className="stats">
                  <StatCard label="Verdict" value={scanLabel(report.summary.verdict)} tone={scanTone(report.summary.verdict)} />
                  <StatCard label="Payloads" value={String(report.summary.payload_count)} />
                  <StatCard label="Timing leaks" value={String(report.summary.timing_leaks)} tone={report.summary.timing_leaks > 0 ? "danger" : "ok"} />
                  <StatCard label="Structural" value={String(report.summary.structural_leaks)} tone={report.summary.structural_leaks > 0 ? "warn" : "ok"} />
                  <StatCard label="Requests" value={String(report.summary.requests)} hint={formatRate(report.summary.requests_per_second)} />
                  <StatCard label="Duration" value={formatDuration(report.summary.duration_s)} hint={String(report.summary.failures) + " dropped"} />
                </div>

                <p className="verdict-line">{summariseScan(report.summary)}</p>

                <PayloadTable payloads={report.payloads} selected={selectedProbe} onSelect={setSelectedProbe} />

                <div className="charts">
                  <section className="chart-card" aria-labelledby="violin-title">
                    <h3 id="violin-title">Timing distribution</h3>
                    {activeDistribution !== null ? (
                      <ViolinPlot baseline={activeDistribution.baseline} probe={activeDistribution.probe} />
                    ) : (
                      <p className="muted">No samples recorded for this payload.</p>
                    )}
                  </section>
                  <section className="chart-card" aria-labelledby="curve-title">
                    <h3 id="curve-title">Confidence curve</h3>
                    {activeDistribution !== null && distributions !== null ? (
                      <ConfidenceCurve
                        points={activeDistribution.curve}
                        alphaAdjusted={distributions.alpha_adjusted}
                      />
                    ) : (
                      <p className="muted">No interim looks recorded for this payload.</p>
                    )}
                  </section>
                </div>

                <CurlBlock command={report.reproduction} />

                <dl className="meta">
                  <div>
                    <dt>Target</dt>
                    <dd className="mono">{report.target_url}</dd>
                  </div>
                  <div>
                    <dt>Mode</dt>
                    <dd>
                      {report.config.mode} - alpha {report.config.alpha} - {report.config.samples} samples/arm
                    </dd>
                  </div>
                  <div>
                    <dt>Plan</dt>
                    <dd className="mono">{report.plan_fingerprint.slice(0, 16)}</dd>
                  </div>
                  <div>
                    <dt>Finished</dt>
                    <dd>{report.finished_at.replace("T", " ").slice(0, 19)}</dd>
                  </div>
                </dl>
              </div>
            ) : null}
          </section>
        </div>

        <aside className="column-side">
          <section className="panel history" aria-labelledby="history-title">
            <div className="panel-head">
              <h2 id="history-title">History</h2>
              <button
                type="button"
                className="button ghost"
                onClick={() => {
                  void refreshList();
                }}
              >
                Refresh
              </button>
            </div>
            {scans.length === 0 ? (
              <EmptyState title="No scans yet" hint="Completed scans appear here with their verdict." />
            ) : (
              <ul className="scan-list">
                {scans.map((scan) => (
                  <li key={scan.id}>
                    <button
                      type="button"
                      className={"scan-item" + (scan.id === activeId ? " active" : "")}
                      onClick={() => setActiveId(scan.id)}
                    >
                      <span className="scan-line">
                        <Pill tone={statusTone(scan.status)}>{scan.status}</Pill>
                        <span className="mono small">{scan.id.slice(0, 8)}</span>
                      </span>
                      <span className="scan-target">{scan.target_url}</span>
                      <span className="scan-line muted small">
                        {scan.mode} - {formatPercent(scan.progress.percent)} - {scan.summary?.verdict ?? "pending"}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>

          <section className="panel ethics" aria-labelledby="ethics-title">
            <h2 id="ethics-title">Authorised use</h2>
            <p>
              This console drives real requests at the target. Only scan systems you own or have
              written permission to test. The bundled sandbox is intentionally vulnerable and must
              stay on loopback.
            </p>
            <p className="muted small">
              The engine never sends destructive statements: payloads are boolean predicates, and
              the probe only measures timing and response structure.
            </p>
          </section>
        </aside>
      </main>

      <footer className="footer">
        <span>blind-sql-differential-oracle {report?.tool.version ?? ""}</span>
        <span className="muted">Welch t-test - Bonferroni over interim looks - token level diff</span>
      </footer>
    </div>
  );
}
