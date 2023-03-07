import type { PayloadResult } from "../types";
import { formatConfidenceInterval, formatMilliseconds, formatPValue, formatRatio } from "../lib/format";
import { confidenceLabel, reasonLabel, verdictLabel, verdictTone } from "../lib/verdict";
import { Pill } from "./Primitives";

interface Props {
  payloads: PayloadResult[];
  selected: string | null;
  onSelect: (probeId: string) => void;
}

export function PayloadTable({ payloads, selected, onSelect }: Props) {
  if (payloads.length === 0) {
    return <p className="muted">This report has no payloads.</p>;
  }
  return (
    <div className="table-wrap">
      <table className="payload-table">
        <thead>
          <tr>
            <th scope="col">Probe</th>
            <th scope="col">Truth</th>
            <th scope="col">Verdict</th>
            <th scope="col">Effect</th>
            <th scope="col">p-value</th>
            <th scope="col">95% CI</th>
            <th scope="col">Structure</th>
          </tr>
        </thead>
        <tbody>
          {payloads.map((payload) => {
            const isSelected = payload.probe_id === selected;
            const timing = payload.timing;
            const structure = payload.structure;
            return (
              <tr
                key={payload.probe_id}
                className={isSelected ? "selected" : undefined}
                tabIndex={0}
                aria-selected={isSelected}
                onClick={() => onSelect(payload.probe_id)}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    onSelect(payload.probe_id);
                  }
                }}
              >
                <td>
                  <span className="probe-name">{payload.template}</span>
                  <span className="probe-meta">
                    {payload.encoding} - {payload.probe_id.slice(-8)}
                  </span>
                </td>
                <td>
                  <span className={payload.truth ? "truth true" : "truth false"}>
                    {payload.truth ? "TRUE" : "FALSE"}
                  </span>
                </td>
                <td>
                  <Pill tone={verdictTone(payload.verdict)}>{verdictLabel(payload.verdict)}</Pill>
                  <span className="probe-meta">{confidenceLabel(payload.confidence)}</span>
                </td>
                <td>
                  {timing !== null ? (
                    <>
                      <span className="mono">{formatMilliseconds(timing.effect_ms)}</span>
                      <span className="probe-meta">{timing.effect_label}</span>
                    </>
                  ) : (
                    <span className="muted">-</span>
                  )}
                </td>
                <td className="mono">
                  {timing !== null ? formatPValue(timing.p_value) : <span className="muted">-</span>}
                </td>
                <td className="mono">
                  {timing !== null ? (
                    formatConfidenceInterval(timing.ci95)
                  ) : (
                    <span className="muted">-</span>
                  )}
                </td>
                <td>
                  {structure !== null ? (
                    <>
                      <span className="mono">J {formatRatio(structure.jaccard, 3)}</span>
                      <span className="probe-meta">
                        {structure.verdict} - {structure.reasons.join(", ") || "no drift"}
                      </span>
                    </>
                  ) : (
                    <span className="muted">not measured</span>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      <p className="muted small">
        Rows are keyboard navigable. Selecting a row swaps the distribution and confidence panels.
        {payloads.some((payload) => payload.timing !== null)
          ? " Effect values are probe minus baseline; positive means the payload was slower."
          : ""}
      </p>
      {payloads.some((payload) => payload.timing !== null && payload.timing.reason !== "significant")
        ? reasonHint(payloads)
        : null}
    </div>
  );
}

function reasonHint(payloads: PayloadResult[]): JSX.Element {
  const reasons = Array.from(
    new Set(
      payloads
        .map((payload) => payload.timing?.reason)
        .filter((reason): reason is string => typeof reason === "string" && reason !== "significant"),
    ),
  );
  return (
    <p className="muted small">
      Non-significant payloads stopped because: {reasons.map(reasonLabel).join(", ")}.
    </p>
  );
}
