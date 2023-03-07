import { describe, expect, it } from "vitest";

import type { ScanSummary } from "../types";
import {
  confidenceLabel,
  isActionable,
  reasonLabel,
  scanLabel,
  scanTone,
  statusTone,
  summariseScan,
  verdictLabel,
  verdictTone,
} from "./verdict";

const summary: ScanSummary = {
  payload_count: 2,
  timing_leaks: 1,
  structural_leaks: 1,
  clean: 1,
  inconclusive: 0,
  verdict: "vulnerable",
  requests: 44,
  failures: 0,
  duration_s: 1.9,
  requests_per_second: 23.1,
};

describe("verdict colouring", () => {
  it("maps every payload verdict to a tone", () => {
    expect(verdictTone("timing_leak")).toBe("danger");
    expect(verdictTone("structural_leak")).toBe("warn");
    expect(verdictTone("timing_and_structural")).toBe("danger");
    expect(verdictTone("clean")).toBe("ok");
    expect(verdictTone("inconclusive")).toBe("muted");
    expect(verdictTone("unknown-value")).toBe("muted");
  });

  it("labels verdicts and scan outcomes", () => {
    expect(verdictLabel("timing_leak")).toBe("Timing leak");
    expect(verdictLabel("custom")).toBe("custom");
    expect(scanTone("vulnerable")).toBe("danger");
    expect(scanTone("clean")).toBe("ok");
    expect(scanTone(null)).toBe("muted");
    expect(scanLabel("vulnerable")).toBe("Leak confirmed");
    expect(scanLabel(undefined)).toBe("Pending");
  });

  it("marks actionable payloads only", () => {
    expect(isActionable("timing_leak")).toBe(true);
    expect(isActionable("structural_leak")).toBe(true);
    expect(isActionable("clean")).toBe(false);
    expect(isActionable("inconclusive")).toBe(false);
  });
});

describe("scan summaries", () => {
  it("summarises a leaking scan", () => {
    expect(summariseScan(summary)).toBe(
      "2 of 2 payload(s) leaked: 1 timing, 1 structural (44 requests).",
    );
  });

  it("summarises a clean scan", () => {
    const clean = { ...summary, timing_leaks: 0, structural_leaks: 0, verdict: "clean" };
    expect(summariseScan(clean)).toBe("No side channel confirmed across 2 payload(s) and 44 requests.");
  });

  it("maps engine reasons and confidence to readable text", () => {
    expect(reasonLabel("effect_too_small")).toBe("effect below threshold");
    expect(reasonLabel("significant")).toBe("significant");
    expect(reasonLabel("weird")).toBe("weird");
    expect(confidenceLabel("high")).toBe("high confidence");
    expect(confidenceLabel("low")).toBe("low confidence");
    expect(statusTone("failed")).toBe("danger");
    expect(statusTone("running")).toBe("warn");
  });
});
