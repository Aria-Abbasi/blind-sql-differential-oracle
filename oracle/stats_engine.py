"""Statistical core: trimming, Welch's t-test, effect size and adaptive sampling.

The module is deliberately dependency-light. SciPy evaluates the Student t survival function
when it is installed; the hand written regularised incomplete beta function is always
available and is validated against SciPy in the test suite.
"""

from __future__ import annotations

import math
import random
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache

try:  # SciPy is a declared dependency; the fallback keeps the module importable without it.
    from scipy import stats as _scipy_stats
except ImportError:  # pragma: no cover - exercised only in minimal environments
    _scipy_stats = None

HAVE_SCIPY = _scipy_stats is not None

# Clamp for degenerate dispersion: JSON cannot carry infinities.
T_CLAMP = 1.0e12
_MIN_ARM = 3


def _finite(values: Iterable[float], *, label: str) -> list[float]:
    out: list[float] = []
    for value in values:
        converted = float(value)
        if not math.isfinite(converted):
            raise ValueError(f"{label} contains a non-finite value: {value!r}")
        out.append(converted)
    if not out:
        raise ValueError(f"{label} must contain at least one value")
    return out


def _sample_variance(values: Sequence[float], mean: float) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    return sum((value - mean) ** 2 for value in values) / (n - 1)


@dataclass(frozen=True)
class TrimmedStats:
    """Symmetric trimmed summary of one measurement arm."""

    mean: float
    variance: float
    n: int
    removed: int
    kept: tuple[float, ...] = field(default=(), repr=False)

    @property
    def sd(self) -> float:
        return math.sqrt(self.variance)

    def to_dict(self) -> dict[str, float | int]:
        return {
            "mean": self.mean,
            "variance": self.variance,
            "sd": self.sd,
            "n": self.n,
            "removed": self.removed,
        }


def trimmed_stats(samples: Sequence[float], trim: float = 0.1) -> TrimmedStats:
    """Return mean/variance after dropping floor(trim * n) values from each tail.

    Trimming is symmetric and by value (the input is sorted first), which is what keeps a
    single 400 ms scheduler hiccup from dominating a 40 ms timing signal. A trim fraction of
    0.5 or more would discard the whole sample, so it is refused.
    """
    if not 0.0 <= trim < 0.5:
        raise ValueError("trim must satisfy 0 <= trim < 0.5")
    values = sorted(_finite(samples, label="samples"))
    total = len(values)
    cut = math.floor(trim * total)
    kept = values[cut : total - cut] if cut else values
    if not kept:
        raise ValueError("trim removed every sample")
    mean = math.fsum(kept) / len(kept)
    return TrimmedStats(
        mean=mean,
        variance=_sample_variance(kept, mean),
        n=len(kept),
        removed=total - len(kept),
        kept=tuple(kept),
    )


def _betacf(a: float, b: float, x: float) -> float:
    """Continued fraction for the incomplete beta function (modified Lentz)."""
    max_iterations = 300
    epsilon = 3.0e-16
    tiny = 1.0e-300
    qab = a + b
    qap = a + 1.0
    qam = a - 1.0
    c = 1.0
    d = 1.0 - qab * x / qap
    if abs(d) < tiny:
        d = tiny
    d = 1.0 / d
    h = d
    for m in range(1, max_iterations + 1):
        m2 = 2 * m
        numerator = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + numerator * d
        if abs(d) < tiny:
            d = tiny
        c = 1.0 + numerator / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        h *= d * c
        numerator = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + numerator * d
        if abs(d) < tiny:
            d = tiny
        c = 1.0 + numerator / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < epsilon:
            break
    return h


def regularized_incomplete_beta(a: float, b: float, x: float) -> float:
    """Regularised incomplete beta function I_x(a, b) for positive a and b."""
    if a <= 0 or b <= 0:
        raise ValueError("a and b must be positive")
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    log_front = (
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log1p(-x)
    )
    front = math.exp(log_front)
    if x < (a + 1.0) / (a + b + 2.0):
        return front * _betacf(a, b, x) / a
    return 1.0 - front * _betacf(b, a, 1.0 - x) / b


def student_t_two_sided_p(t_stat: float, df: float) -> float:
    """Two-sided p-value of Student's t with df degrees of freedom.

    Uses the identity P(|T| > t) = I_{df/(df+t^2)}(df/2, 1/2).
    """
    if df <= 0:
        raise ValueError("df must be positive")
    if not math.isfinite(t_stat):
        return 0.0
    if t_stat == 0.0:
        return 1.0
    magnitude = abs(float(t_stat))
    x = df / (df + magnitude * magnitude)
    p_value = regularized_incomplete_beta(df / 2.0, 0.5, x)
    return min(1.0, max(0.0, p_value))


@dataclass(frozen=True)
class WelchResult:
    """Outcome of a Welch unequal-variance t-test."""

    mean_a: float
    mean_b: float
    var_a: float
    var_b: float
    n_a: int
    n_b: int
    t_stat: float
    df: float
    p_value: float

    @property
    def se(self) -> float:
        return math.sqrt(self.var_a / self.n_a + self.var_b / self.n_b)

    @property
    def difference(self) -> float:
        return self.mean_a - self.mean_b

    def to_dict(self) -> dict[str, float | int]:
        return {
            "mean_a": self.mean_a,
            "mean_b": self.mean_b,
            "var_a": self.var_a,
            "var_b": self.var_b,
            "n_a": self.n_a,
            "n_b": self.n_b,
            "t_stat": self.t_stat,
            "df": self.df,
            "p_value": self.p_value,
        }


def welch_ttest_pure(a: Sequence[float], b: Sequence[float]) -> WelchResult:
    """Welch t-test using the hand written beta function only."""
    arm_a = _finite(a, label="arm a")
    arm_b = _finite(b, label="arm b")
    n_a, n_b = len(arm_a), len(arm_b)
    if n_a < 2 or n_b < 2:
        raise ValueError("each arm needs at least two samples")
    mean_a = math.fsum(arm_a) / n_a
    mean_b = math.fsum(arm_b) / n_b
    var_a = _sample_variance(arm_a, mean_a)
    var_b = _sample_variance(arm_b, mean_b)
    term_a = var_a / n_a
    term_b = var_b / n_b
    se = math.sqrt(term_a + term_b)
    difference = mean_a - mean_b
    if se == 0.0:
        if difference == 0.0:
            return WelchResult(
                mean_a, mean_b, var_a, var_b, n_a, n_b, 0.0, float(n_a + n_b - 2), 1.0
            )
        t_stat = math.copysign(T_CLAMP, difference)
        return WelchResult(
            mean_a, mean_b, var_a, var_b, n_a, n_b, t_stat, float(n_a + n_b - 2), 0.0
        )
    denominator = term_a**2 / (n_a - 1) + term_b**2 / (n_b - 1)
    df = (term_a + term_b) ** 2 / denominator if denominator > 0 else float(n_a + n_b - 2)
    t_stat = difference / se
    p_value = student_t_two_sided_p(t_stat, df)
    return WelchResult(mean_a, mean_b, var_a, var_b, n_a, n_b, t_stat, df, p_value)


def welch_ttest(a: Sequence[float], b: Sequence[float]) -> WelchResult:
    """Welch t-test; the p-value comes from SciPy when available."""
    result = welch_ttest_pure(a, b)
    if _scipy_stats is None:
        return result
    p_value = float(2.0 * _scipy_stats.t.sf(abs(result.t_stat), result.df))
    return WelchResult(
        result.mean_a,
        result.mean_b,
        result.var_a,
        result.var_b,
        result.n_a,
        result.n_b,
        result.t_stat,
        result.df,
        min(1.0, max(0.0, p_value)),
    )


def cohens_d(a: Sequence[float], b: Sequence[float]) -> float:
    """Pooled standard deviation effect size (mean_a - mean_b) / s_pooled."""
    arm_a = _finite(a, label="arm a")
    arm_b = _finite(b, label="arm b")
    n_a, n_b = len(arm_a), len(arm_b)
    if n_a < 2 or n_b < 2:
        raise ValueError("each arm needs at least two samples")
    mean_a = math.fsum(arm_a) / n_a
    mean_b = math.fsum(arm_b) / n_b
    var_a = _sample_variance(arm_a, mean_a)
    var_b = _sample_variance(arm_b, mean_b)
    pooled = ((n_a - 1) * var_a + (n_b - 1) * var_b) / (n_a + n_b - 2)
    if pooled <= 0.0:
        difference = mean_a - mean_b
        return 0.0 if difference == 0.0 else math.copysign(T_CLAMP, difference)
    return (mean_a - mean_b) / math.sqrt(pooled)


def effect_label(d: float) -> str:
    """Coarse Cohen's d bucket used by the console chips."""
    magnitude = abs(d)
    if magnitude < 0.2:
        return "negligible"
    if magnitude < 0.5:
        return "small"
    if magnitude < 0.8:
        return "medium"
    return "large"


@lru_cache(maxsize=256)
def _t_critical_cached(df_milli: int, confidence_milli: int) -> float:
    df = df_milli / 1000.0
    confidence = confidence_milli / 1000.0
    target = 1.0 - confidence
    low, high = 0.0, 1.0
    while student_t_two_sided_p(high, df) > target and high < 1.0e6:
        high *= 2.0
    for _ in range(200):
        middle = 0.5 * (low + high)
        if student_t_two_sided_p(middle, df) > target:
            low = middle
        else:
            high = middle
        if high - low < 1.0e-12:
            break
    return 0.5 * (low + high)


def t_critical(df: float, confidence: float = 0.95) -> float:
    """Two-sided critical value t* such that P(|T| > t*) = 1 - confidence."""
    if df <= 0:
        raise ValueError("df must be positive")
    if not 0.0 < confidence < 1.0:
        raise ValueError("confidence must be in (0, 1)")
    return _t_critical_cached(round(df * 1000), round(confidence * 1000))


def confidence_interval(
    difference: float, se: float, df: float, confidence: float = 0.95
) -> tuple[float, float]:
    """Two-sided confidence interval around a mean difference."""
    if se < 0:
        raise ValueError("se must be non negative")
    half_width = t_critical(df, confidence) * se
    return (difference - half_width, difference + half_width)


@dataclass(frozen=True)
class CurvePoint:
    """One interim look of the confidence curve shown in the console."""

    n: int
    p_value: float
    t_stat: float
    effect_ms: float
    ci_low: float
    ci_high: float

    def to_dict(self) -> dict[str, float | int]:
        return {
            "n": self.n,
            "p_value": self.p_value,
            "t_stat": self.t_stat,
            "effect_ms": self.effect_ms,
            "ci_low": self.ci_low,
            "ci_high": self.ci_high,
        }


def confidence_curve(
    baseline: Sequence[float],
    probe: Sequence[float],
    *,
    step: int = 10,
    trim: float = 0.1,
) -> tuple[CurvePoint, ...]:
    """Recompute the t-statistic and p-value for successive prefixes of both arms."""
    if step < 1:
        raise ValueError("step must be at least 1")
    base = _finite(baseline, label="baseline")
    prob = _finite(probe, label="probe")
    limit = min(len(base), len(prob))
    if limit < 4:
        return ()
    points: list[CurvePoint] = []
    for n in range(step, limit + 1, step):
        try:
            base_stats = trimmed_stats(base[:n], trim=trim)
            probe_stats = trimmed_stats(prob[:n], trim=trim)
            test = welch_ttest(base_stats.kept, probe_stats.kept)
        except ValueError:
            continue
        low, high = confidence_interval(probe_stats.mean - base_stats.mean, test.se, test.df)
        points.append(
            CurvePoint(
                n=n,
                p_value=test.p_value,
                t_stat=test.t_stat,
                effect_ms=probe_stats.mean - base_stats.mean,
                ci_low=low,
                ci_high=high,
            )
        )
    return tuple(points)


@dataclass(frozen=True)
class Conclusion:
    """Decision produced by the adaptive sampler for one probed payload."""

    deliberate: bool
    p_value: float
    t_stat: float
    df: float
    effect_ms: float
    ci95: tuple[float, float]
    samples_used: int
    reason: str
    looks: int = 0
    alpha_adjusted: float = 0.0
    cohens_d: float = 0.0
    effect_label: str = "negligible"
    baseline: TrimmedStats | None = None
    probe: TrimmedStats | None = None
    direction: str = "none"

    def to_dict(self) -> dict[str, object]:
        return {
            "deliberate": self.deliberate,
            "p_value": self.p_value,
            "t_stat": self.t_stat,
            "df": self.df,
            "effect_ms": self.effect_ms,
            "ci95": [self.ci95[0], self.ci95[1]],
            "samples_used": self.samples_used,
            "reason": self.reason,
            "looks": self.looks,
            "alpha_adjusted": self.alpha_adjusted,
            "cohens_d": self.cohens_d,
            "effect_label": self.effect_label,
            "direction": self.direction,
            "baseline": self.baseline.to_dict() if self.baseline else None,
            "probe": self.probe.to_dict() if self.probe else None,
        }


def _direction(effect_ms: float) -> str:
    if effect_ms > 0:
        return "probe_slower"
    if effect_ms < 0:
        return "probe_faster"
    return "none"


class AdaptiveSampler:
    """Sequential sampler that adds batches until the timing shift is established.

    The caller pulls the next batch size, measures that many requests per arm, feeds them
    back through add_batch, and receives either None (keep sampling) or a final Conclusion.

    Bonferroni honesty: the number of interim looks is fixed by construction
    (max_samples, initial_samples and batch), so the per-look threshold is
    alpha / planned_looks. That keeps the family-wise false positive rate at alpha instead
    of the inflated rate a naive stop-the-first-time-p-is-small rule produces.
    """

    def __init__(
        self,
        *,
        alpha: float = 0.001,
        min_effect_ms: float = 1.0,
        initial_samples: int = 10,
        batch: int = 10,
        max_samples: int = 120,
        trim: float = 0.1,
    ) -> None:
        if not 0.0 < alpha < 1.0:
            raise ValueError("alpha must be in (0, 1)")
        if min_effect_ms < 0:
            raise ValueError("min_effect_ms must be non negative")
        if initial_samples < _MIN_ARM:
            raise ValueError(f"initial_samples must be at least {_MIN_ARM}")
        if batch < 1:
            raise ValueError("batch must be at least 1")
        if max_samples < _MIN_ARM:
            raise ValueError(f"max_samples must be at least {_MIN_ARM}")
        if not 0.0 <= trim < 0.5:
            raise ValueError("trim must satisfy 0 <= trim < 0.5")
        self.alpha = float(alpha)
        self.min_effect_ms = float(min_effect_ms)
        # A caller may cap the budget below the default first batch; take one smaller look
        # instead of refusing to sample at all.
        self.initial_samples = min(int(initial_samples), int(max_samples))
        self.batch = int(batch)
        self.max_samples = int(max_samples)
        self.trim = float(trim)
        self.looks_planned = 1 + math.ceil((max_samples - initial_samples) / batch)
        self.alpha_adjusted = self.alpha / self.looks_planned
        self._baseline: list[float] = []
        self._probe: list[float] = []
        self._looks = 0
        self._saw_small_significant = False
        self._conclusion: Conclusion | None = None
        self._last: Conclusion | None = None

    @property
    def baseline(self) -> tuple[float, ...]:
        return tuple(self._baseline)

    @property
    def probe(self) -> tuple[float, ...]:
        return tuple(self._probe)

    @property
    def looks(self) -> int:
        return self._looks

    def next_batch_size(self) -> int:
        """Number of additional requests to take per arm; 0 when sampling is finished."""
        if self._conclusion is not None:
            return 0
        if self._looks >= self.looks_planned:
            return 0
        taken = max(len(self._baseline), len(self._probe))
        if taken >= self.max_samples:
            return 0
        size = self.initial_samples if taken == 0 else self.batch
        return min(size, self.max_samples - taken)

    @property
    def _at_cap(self) -> bool:
        return min(len(self._baseline), len(self._probe)) >= self.max_samples

    def add_batch(self, baseline: Sequence[float], probe: Sequence[float]) -> Conclusion | None:
        """Absorb one batch per arm; return a conclusion when sampling may stop."""
        if self._conclusion is not None:
            return self._conclusion
        base = _finite(baseline, label="baseline batch") if len(baseline) else []
        prob = _finite(probe, label="probe batch") if len(probe) else []
        self._baseline.extend(base)
        self._probe.extend(prob)
        self._looks += 1
        self._last = self._evaluate()
        if self._last.reason == "significant":
            self._conclusion = self._last
            return self._conclusion
        if self._last.reason == "effect_too_small":
            self._saw_small_significant = True
        at_sample_cap = min(len(self._baseline), len(self._probe)) >= self.max_samples
        if at_sample_cap or self._looks >= self.looks_planned:
            self._conclusion = self.finish()
            return self._conclusion
        return None

    def _evaluate(self) -> Conclusion:
        arm_base: TrimmedStats | None = None
        arm_prob: TrimmedStats | None = None
        if self._baseline:
            arm_base = trimmed_stats(self._baseline, trim=self.trim)
        if self._probe:
            arm_prob = trimmed_stats(self._probe, trim=self.trim)
        insufficient = (
            arm_base is None
            or arm_prob is None
            or arm_base.n < 2
            or arm_prob.n < 2
            or len(self._baseline) < _MIN_ARM
            or len(self._probe) < _MIN_ARM
        )
        if insufficient:
            return self._build(
                deliberate=False,
                p_value=1.0,
                t_stat=0.0,
                df=0.0,
                effect_ms=0.0,
                ci95=(0.0, 0.0),
                reason="insufficient_data",
                baseline=arm_base,
                probe=arm_prob,
                d=0.0,
            )
        test = welch_ttest(arm_base.kept, arm_prob.kept)
        effect = arm_prob.mean - arm_base.mean
        low, high = confidence_interval(effect, test.se, test.df)
        d = cohens_d(arm_base.kept, arm_prob.kept)
        label = effect_label(d)
        significant = test.p_value <= self.alpha_adjusted
        if significant and effect >= self.min_effect_ms:
            reason, deliberate = "significant", True
        elif significant:
            reason, deliberate = "effect_too_small", False
        else:
            reason = "sample_cap" if self._at_cap else "pending"
            deliberate = False
        return self._build(
            deliberate=deliberate,
            p_value=test.p_value,
            t_stat=test.t_stat,
            df=test.df,
            effect_ms=effect,
            ci95=(low, high),
            reason=reason,
            baseline=arm_base,
            probe=arm_prob,
            d=d,
            label=label,
        )

    def _build(
        self,
        *,
        deliberate: bool,
        p_value: float,
        t_stat: float,
        df: float,
        effect_ms: float,
        ci95: tuple[float, float],
        reason: str,
        baseline: TrimmedStats | None,
        probe: TrimmedStats | None,
        d: float,
        label: str | None = None,
    ) -> Conclusion:
        return Conclusion(
            deliberate=deliberate,
            p_value=float(p_value),
            t_stat=float(t_stat),
            df=float(df),
            effect_ms=float(effect_ms),
            ci95=(float(ci95[0]), float(ci95[1])),
            samples_used=min(len(self._baseline), len(self._probe)),
            reason=reason,
            looks=self._looks,
            alpha_adjusted=self.alpha_adjusted,
            cohens_d=float(d),
            effect_label=label or effect_label(d),
            baseline=baseline,
            probe=probe,
            direction=_direction(effect_ms),
        )

    def finish(self) -> Conclusion:
        """Return the terminal conclusion, evaluating the data once if needed."""
        if self._conclusion is not None:
            return self._conclusion
        final = self._last if self._last is not None else self._evaluate()
        if final.reason == "pending":
            reason = "effect_too_small" if self._saw_small_significant else "sample_cap"
            final = self._build(
                deliberate=False,
                p_value=final.p_value,
                t_stat=final.t_stat,
                df=final.df,
                effect_ms=final.effect_ms,
                ci95=final.ci95,
                reason=reason,
                baseline=final.baseline,
                probe=final.probe,
                d=final.cohens_d,
                label=final.effect_label,
            )
        self._conclusion = final
        return final

    def run(
        self,
        draw_baseline: Callable[[int], Sequence[float]],
        draw_probe: Callable[[int], Sequence[float]],
    ) -> Conclusion:
        """Synchronous driver: repeatedly draw batches until a decision is reached."""
        while True:
            size = self.next_batch_size()
            if size == 0:
                return self.finish()
            conclusion = self.add_batch(draw_baseline(size), draw_probe(size))
            if conclusion is not None:
                return conclusion


@dataclass(frozen=True)
class NullCalibration:
    """False positive estimate produced by running the engine on two identical arms."""

    trials: int
    false_positives: int
    rate: float
    alpha: float
    min_effect_ms: float
    max_samples: int
    median_ms: float
    sigma: float

    @property
    def acceptable(self) -> bool:
        return self.rate <= 0.05

    def to_dict(self) -> dict[str, float | int | bool]:
        return {
            "trials": self.trials,
            "false_positives": self.false_positives,
            "rate": self.rate,
            "alpha": self.alpha,
            "min_effect_ms": self.min_effect_ms,
            "max_samples": self.max_samples,
            "median_ms": self.median_ms,
            "sigma": self.sigma,
            "acceptable": self.acceptable,
        }


def null_calibration(
    *,
    trials: int = 100,
    seed: int = 20230214,
    median_ms: float = 10.0,
    sigma: float = 0.9,
    alpha: float = 0.001,
    min_effect_ms: float = 10.0,
    max_samples: int = 120,
) -> NullCalibration:
    """Draw both arms from the same log-normal law and count false conclusions.

    sigma is the log-space shape of the distribution; with median_ms = 10 and sigma = 0.9 the
    right tail reaches roughly 100 ms, which is the jitter profile the engine has to survive
    on a loaded network.
    """
    if trials < 1:
        raise ValueError("trials must be at least 1")
    if median_ms <= 0:
        raise ValueError("median_ms must be positive")
    if sigma < 0:
        raise ValueError("sigma must be non negative")
    rng = random.Random(seed)
    mu = math.log(median_ms)
    false_positives = 0
    for _ in range(trials):
        sampler = AdaptiveSampler(
            alpha=alpha,
            min_effect_ms=min_effect_ms,
            max_samples=max_samples,
        )
        conclusion = sampler.run(
            lambda n: [rng.lognormvariate(mu, sigma) for _ in range(n)],
            lambda n: [rng.lognormvariate(mu, sigma) for _ in range(n)],
        )
        if conclusion.deliberate:
            false_positives += 1
    return NullCalibration(
        trials=trials,
        false_positives=false_positives,
        rate=false_positives / trials,
        alpha=alpha,
        min_effect_ms=min_effect_ms,
        max_samples=max_samples,
        median_ms=median_ms,
        sigma=sigma,
    )
