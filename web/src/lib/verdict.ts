import type { ScanSummary } from "../types";

export type Tone = "danger" | "warn" | "ok" | "muted";

const LABELS: Record<string, string> = {
  timing_leak: "Timing leak",
  structural_leak: "Structural leak",
  timing_and_structural: "Timing + structural",
  clean: "Clean",
  inconclusive: "Inconclusive",
};

const TONES: Record<string, Tone> = {
  timing_leak: "danger",
  structural_leak: "warn",
  timing_and_structural: "danger",
  clean: "ok",
  inconclusive: "muted",
};

export function verdictLabel(verdict: string): string {
  return LABELS[verdict] ?? verdict;
}

export function verdictTone(verdict: string): Tone {
  return TONES[verdict] ?? "muted";
}

export function isActionable(verdict: string): boolean {
  return verdict === "timing_leak" || verdict === "structural_leak" || verdict === "timing_and_structural";
}

export function scanTone(verdict: string | null | undefined): Tone {
  if (verdict === "vulnerable") {
    return "danger";
  }
  if (verdict === "clean") {
    return "ok";
  }
  return "muted";
}

export function scanLabel(verdict: string | null | undefined): string {
  if (verdict === "vulnerable") {
    return "Leak confirmed";
  }
  if (verdict === "clean") {
    return "No leak detected";
  }
  if (verdict === "inconclusive") {
    return "Inconclusive";
  }
  return "Pending";
}

export function statusTone(status: string): Tone {
  if (status === "completed") {
    return "ok";
  }
  if (status === "failed") {
    return "danger";
  }
  if (status === "running" || status === "queued") {
    return "warn";
  }
  return "muted";
}

export function confidenceLabel(confidence: string): string {
  if (confidence === "high") {
    return "high confidence";
  }
  if (confidence === "medium") {
    return "medium confidence";
  }
  return "low confidence";
}

export function summariseScan(summary: ScanSummary): string {
  const leaks = summary.timing_leaks + summary.structural_leaks;
  if (leaks === 0) {
    return (
      "No side channel confirmed across " +
      summary.payload_count +
      " payload(s) and " +
      summary.requests +
      " requests."
    );
  }
  return (
    leaks +
    " of " +
    summary.payload_count +
    " payload(s) leaked: " +
    summary.timing_leaks +
    " timing, " +
    summary.structural_leaks +
    " structural (" +
    summary.requests +
    " requests)."
  );
}

export function reasonLabel(reason: string): string {
  if (reason === "significant") {
    return "significant";
  }
  if (reason === "effect_too_small") {
    return "effect below threshold";
  }
  if (reason === "sample_cap") {
    return "sample cap reached";
  }
  if (reason === "insufficient_data") {
    return "insufficient data";
  }
  return reason;
}
