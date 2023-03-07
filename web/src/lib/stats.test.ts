import { describe, expect, it } from "vitest";

import { mean, quantile, trimmedMean } from "./stats";

describe("trimmedMean", () => {
  it("drops the requested fraction from both tails", () => {
    expect(trimmedMean([0, 1, 2, 3, 4, 5, 6, 7, 8, 9], 0.1)).toBeCloseTo(4.5, 6);
  });

  it("is pulled far less than the raw mean by a single stalled request", () => {
    const sample = [10, 10, 10, 10, 10, 10, 10, 10, 10, 1000];
    expect(mean(sample)).toBeCloseTo(109, 6);
    expect(trimmedMean(sample, 0.1)).toBeCloseTo(10, 6);
  });

  it("returns NaN for an empty sample and the median for a fully trimmed one", () => {
    expect(Number.isNaN(trimmedMean([]))).toBe(true);
    expect(trimmedMean([3, 1, 2], 0.49)).toBe(2);
  });

  it("ignores non finite samples", () => {
    expect(trimmedMean([Number.NaN, 1, 2, 3])).toBeCloseTo(2, 6);
  });
});

describe("quantile", () => {
  it("interpolates between neighbouring order statistics", () => {
    const sample = [0, 10, 20, 30];
    expect(quantile(sample, 0)).toBe(0);
    expect(quantile(sample, 0.5)).toBeCloseTo(15, 6);
    expect(quantile(sample, 1)).toBe(30);
  });
});
