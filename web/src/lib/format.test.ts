import { describe, expect, it } from "vitest";

import {
  clampNumber,
  formatConfidenceInterval,
  formatDuration,
  formatMilliseconds,
  formatPValue,
  formatPercent,
  formatRate,
  formatRatio,
  formatSignedMilliseconds,
  pValueTone,
  truncateMiddle,
} from "./format";

describe("formatMilliseconds", () => {
  it("keeps two decimals and the unit", () => {
    expect(formatMilliseconds(12.3456)).toBe("12.35 ms");
    expect(formatMilliseconds(0)).toBe("0.00 ms");
    expect(formatMilliseconds(Number.NaN)).toBe("-");
  });

  it("formats a signed effect", () => {
    expect(formatSignedMilliseconds(40.353)).toBe("+40.35 ms");
    expect(formatSignedMilliseconds(-0.574)).toBe("-0.57 ms");
    expect(formatSignedMilliseconds(0)).toBe("0.00 ms");
  });
});

describe("formatPValue", () => {
  it("switches notation at the documented thresholds", () => {
    expect(formatPValue(0)).toBe("< 1e-12");
    expect(formatPValue(1e-9)).toBe("< 0.0001");
    expect(formatPValue(0.0042)).toBe("0.0042");
    expect(formatPValue(0.5)).toBe("0.500");
    expect(formatPValue(Number.NaN)).toBe("-");
  });

  it("buckets p-values against the corrected alpha", () => {
    expect(pValueTone(1e-8, 0.0001)).toBe("strong");
    expect(pValueTone(0.002, 0.0001)).toBe("marginal");
    expect(pValueTone(0.4, 0.0001)).toBe("weak");
  });
});

describe("interval, rate and duration formatting", () => {
  it("renders a confidence interval", () => {
    expect(formatConfidenceInterval([37.95, 42.76])).toBe("37.95 .. 42.76 ms");
    expect(formatConfidenceInterval([])).toBe("-");
  });

  it("renders request rates", () => {
    expect(formatRate(17.485)).toBe("17.5 req/s");
    expect(formatRate(0)).toBe("0.0 req/s");
    expect(formatRate(240.2)).toBe("240 req/s");
  });

  it("renders durations", () => {
    expect(formatDuration(4.8041)).toBe("4.8s");
    expect(formatDuration(75)).toBe("1m 15s");
  });

  it("renders percentages, ratios and helpers", () => {
    expect(formatPercent(100)).toBe("100%");
    expect(formatPercent(42.4, 1)).toBe("42.4%");
    expect(formatRatio(0.998765)).toBe("0.9988");
    expect(clampNumber(4, 0, 2)).toBe(2);
    expect(clampNumber(Number.NaN, 1, 2)).toBe(1);
    expect(truncateMiddle("and_true-raw-true-64446daf590e", 6)).toBe("and_tr...af590e");
  });
});
