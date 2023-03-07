export const MIN_ALPHA = 0.0001;

export function clampNumber(value: number, low: number, high: number): number {
  if (Number.isNaN(value)) {
    return low;
  }
  return Math.min(high, Math.max(low, value));
}

export function formatMilliseconds(value: number, digits: number = 2): string {
  if (!Number.isFinite(value)) {
    return "-";
  }
  return value.toFixed(digits) + " ms";
}

export function formatSignedMilliseconds(value: number, digits: number = 2): string {
  if (!Number.isFinite(value)) {
    return "-";
  }
  const sign = value > 0 ? "+" : "";
  return sign + value.toFixed(digits) + " ms";
}

export function formatPValue(value: number): string {
  if (!Number.isFinite(value) || value < 0) {
    return "-";
  }
  if (value === 0) {
    return "< 1e-12";
  }
  if (value < 0.0001) {
    return "< 0.0001";
  }
  if (value < 0.01) {
    return value.toFixed(4);
  }
  return value.toFixed(3);
}

export function formatConfidenceInterval(
  interval: readonly [number, number] | number[],
  digits: number = 2,
): string {
  const low = interval[0];
  const high = interval[1];
  if (low === undefined || high === undefined || !Number.isFinite(low) || !Number.isFinite(high)) {
    return "-";
  }
  return low.toFixed(digits) + " .. " + high.toFixed(digits) + " ms";
}

export function formatRate(requestsPerSecond: number): string {
  if (!Number.isFinite(requestsPerSecond) || requestsPerSecond <= 0) {
    return "0.0 req/s";
  }
  if (requestsPerSecond >= 100) {
    return requestsPerSecond.toFixed(0) + " req/s";
  }
  return requestsPerSecond.toFixed(1) + " req/s";
}

export function formatPercent(value: number, digits: number = 0): string {
  if (!Number.isFinite(value)) {
    return "0%";
  }
  return clampNumber(value, 0, 100).toFixed(digits) + "%";
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) {
    return "0s";
  }
  if (seconds < 60) {
    return seconds.toFixed(1) + "s";
  }
  const minutes = Math.floor(seconds / 60);
  const rest = Math.round(seconds - minutes * 60);
  return minutes + "m " + String(rest).padStart(2, "0") + "s";
}

export function formatRatio(value: number, digits: number = 4): string {
  if (!Number.isFinite(value)) {
    return "-";
  }
  return value.toFixed(digits);
}

export type PTone = "strong" | "marginal" | "weak";

export function pValueTone(pValue: number, alphaAdjusted: number): PTone {
  if (!Number.isFinite(pValue)) {
    return "weak";
  }
  if (pValue <= alphaAdjusted) {
    return "strong";
  }
  if (pValue <= 0.05) {
    return "marginal";
  }
  return "weak";
}

export function truncateMiddle(value: string, keep: number = 18): string {
  if (value.length <= keep * 2 + 3) {
    return value;
  }
  return value.slice(0, keep) + "..." + value.slice(value.length - keep);
}
