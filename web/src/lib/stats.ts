/** Small, dependency free statistics helpers used by the distribution plots. */

export function mean(values: number[]): number {
  if (values.length === 0) {
    return Number.NaN;
  }
  return values.reduce((total, value) => total + value, 0) / values.length;
}

/**
 * Symmetric trimmed mean. The same fraction is discarded from both tails, which is what the
 * report uses to keep a single stalled request from moving the summary statistic.
 */
export function trimmedMean(values: number[], fraction = 0.1): number {
  const finite = values.filter((value) => Number.isFinite(value)).sort((left, right) => left - right);
  if (finite.length === 0) {
    return Number.NaN;
  }
  const bound = Math.min(Math.max(fraction, 0), 0.49);
  const cut = Math.floor(finite.length * bound);
  const kept = finite.slice(cut, finite.length - cut);
  if (kept.length === 0) {
    return finite[Math.floor(finite.length / 2)] ?? Number.NaN;
  }
  return kept.reduce((total, value) => total + value, 0) / kept.length;
}

export function quantile(values: number[], position: number): number {
  const finite = values.filter((value) => Number.isFinite(value)).sort((left, right) => left - right);
  if (finite.length === 0) {
    return Number.NaN;
  }
  const clamped = Math.min(Math.max(position, 0), 1);
  const index = clamped * (finite.length - 1);
  const lower = Math.floor(index);
  const upper = Math.ceil(index);
  const lowerValue = finite[lower] ?? Number.NaN;
  if (lower === upper) {
    return lowerValue;
  }
  const upperValue = finite[upper] ?? lowerValue;
  const weight = index - lower;
  return lowerValue * (1 - weight) + upperValue * weight;
}
