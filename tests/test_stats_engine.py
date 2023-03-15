"""Unit tests for the statistical core."""

from __future__ import annotations

import math
import random
import statistics

import pytest

from oracle.stats_engine import (
    AdaptiveSampler,
    cohens_d,
    confidence_curve,
    confidence_interval,
    effect_label,
    null_calibration,
    regularized_incomplete_beta,
    student_t_two_sided_p,
    t_critical,
    trimmed_stats,
    welch_ttest,
    welch_ttest_pure,
)

BASELINE = [10.2, 10.8, 11.1, 9.7, 10.5, 10.0, 9.9, 10.4]
SLOW = [12.1, 11.7, 12.6, 11.9, 12.3, 12.0, 11.8, 12.4]


def _lognormal(rng: random.Random, count: int, *, shift: float = 0.0) -> list[float]:
    return [rng.lognormvariate(math.log(8.0), 0.35) + shift for _ in range(count)]


def test_welch_matches_the_hand_computed_vector() -> None:
    """t, df and p are recomputed from the textbook formulas inside the test."""
    mean_a = statistics.mean(BASELINE)
    mean_b = statistics.mean(SLOW)
    var_a = statistics.variance(BASELINE)
    var_b = statistics.variance(SLOW)
    n_a, n_b = len(BASELINE), len(SLOW)
    se = math.sqrt(var_a / n_a + var_b / n_b)
    expected_t = (mean_a - mean_b) / se
    expected_df = (var_a / n_a + var_b / n_b) ** 2 / (
        (var_a / n_a) ** 2 / (n_a - 1) + (var_b / n_b) ** 2 / (n_b - 1)
    )

    result = welch_ttest(BASELINE, SLOW)

    assert result.mean_a == pytest.approx(mean_a, rel=1e-12)
    assert result.mean_b == pytest.approx(mean_b, rel=1e-12)
    assert result.t_stat == pytest.approx(expected_t, rel=1e-12)
    assert result.df == pytest.approx(expected_df, rel=1e-12)
    # Table value for this vector: t = -8.884921747089367, df = 12.139380473367645.
    assert result.t_stat == pytest.approx(-8.884921747089367, rel=1e-9)
    assert result.df == pytest.approx(12.139380473367645, rel=1e-9)
    assert result.p_value == pytest.approx(1.1613460699656944e-06, rel=1e-9)


def test_regression_fallback_agrees_with_scipy() -> None:
    """The hand written incomplete beta must match SciPy to 1e-9 on fixed vectors."""
    from scipy import stats as reference

    for a, b, x in ((0.5, 0.5, 0.3), (5.0, 0.5, 0.668), (2.5, 3.5, 0.5), (12.0, 0.5, 0.01)):
        expected = float(reference.beta.cdf(x, a, b))
        assert regularized_incomplete_beta(a, b, x) == pytest.approx(expected, rel=1e-9, abs=1e-15)

    for t_stat, df in ((0.5, 3.0), (1.96, 100.0), (2.228, 10.0), (8.0, 7.0), (40.0, 25.0)):
        expected = float(2.0 * reference.t.sf(t_stat, df))
        assert student_t_two_sided_p(t_stat, df) == pytest.approx(expected, rel=1e-9, abs=1e-15)


def test_pure_welch_agrees_with_the_scipy_path() -> None:
    pure = welch_ttest_pure(BASELINE, SLOW)
    fast = welch_ttest(BASELINE, SLOW)
    assert pure.t_stat == pytest.approx(fast.t_stat, rel=1e-12)
    assert pure.df == pytest.approx(fast.df, rel=1e-12)
    assert pure.p_value == pytest.approx(fast.p_value, rel=1e-9)


def test_two_sided_p_is_symmetric_and_bounded() -> None:
    assert student_t_two_sided_p(0.0, 10.0) == 1.0
    assert student_t_two_sided_p(2.0, 8.0) == pytest.approx(
        student_t_two_sided_p(-2.0, 8.0), rel=1e-15
    )
    for t_stat in (0.1, 1.0, 3.0, 12.0, 200.0):
        p_value = student_t_two_sided_p(t_stat, 9.0)
        assert 0.0 <= p_value <= 1.0
    assert student_t_two_sided_p(200.0, 9.0) < 1e-15
    with pytest.raises(ValueError):
        student_t_two_sided_p(1.0, 0.0)


def test_trimmed_stats_removes_symmetric_tails() -> None:
    samples = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 100.0]
    trimmed = trimmed_stats(samples, trim=0.1)
    assert trimmed.n == 8
    assert trimmed.removed == 2
    assert trimmed.mean == pytest.approx(5.5)
    assert trimmed.variance == pytest.approx(6.0)
    assert trimmed.kept[0] == 2.0 and trimmed.kept[-1] == 9.0
    assert trimmed.mean < statistics.mean(samples)


def test_trimmed_stats_refuses_extreme_fractions() -> None:
    for trim in (-0.1, 0.5, 0.75):
        with pytest.raises(ValueError):
            trimmed_stats([1.0, 2.0, 3.0], trim=trim)
    with pytest.raises(ValueError):
        trimmed_stats([], trim=0.1)
    with pytest.raises(ValueError):
        trimmed_stats([1.0, float("nan")], trim=0.1)


def test_cohens_d_and_effect_labels() -> None:
    d = cohens_d(BASELINE, SLOW)
    pooled = math.sqrt(
        (
            (len(BASELINE) - 1) * statistics.variance(BASELINE)
            + (len(SLOW) - 1) * statistics.variance(SLOW)
        )
        / (len(BASELINE) + len(SLOW) - 2)
    )
    assert d == pytest.approx((statistics.mean(BASELINE) - statistics.mean(SLOW)) / pooled)
    assert effect_label(0.0) == "negligible"
    assert effect_label(-0.3) == "small"
    assert effect_label(0.6) == "medium"
    assert effect_label(-1.4) == "large"


def test_t_critical_and_confidence_interval() -> None:
    assert t_critical(10.0) == pytest.approx(2.228138851986274, rel=1e-9)
    assert t_critical(1.0) > t_critical(60.0)
    low, high = confidence_interval(5.0, 1.0, 18.0)
    assert low < 5.0 < high
    assert (high - low) / 2.0 == pytest.approx(t_critical(18.0))
    with pytest.raises(ValueError):
        confidence_interval(1.0, -1.0, 10.0)


def test_adaptive_sampler_stops_early_on_a_real_shift() -> None:
    rng = random.Random(7)
    sampler = AdaptiveSampler(alpha=0.001, min_effect_ms=20.0, max_samples=120)
    conclusion = sampler.run(
        lambda n: _lognormal(rng, n),
        lambda n: _lognormal(rng, n, shift=60.0),
    )
    assert conclusion.deliberate is True
    assert conclusion.reason == "significant"
    assert conclusion.samples_used < 120
    assert conclusion.effect_ms > 50.0
    assert conclusion.ci95[0] < conclusion.effect_ms < conclusion.ci95[1]
    assert conclusion.direction == "probe_slower"


def test_adaptive_sampler_hits_the_cap_on_identical_arms() -> None:
    rng = random.Random(11)
    sampler = AdaptiveSampler(alpha=0.001, min_effect_ms=10.0, max_samples=40)
    conclusion = sampler.run(lambda n: _lognormal(rng, n), lambda n: _lognormal(rng, n))
    assert conclusion.deliberate is False
    assert conclusion.samples_used == 40
    assert conclusion.reason in {"sample_cap", "effect_too_small"}
    assert conclusion.effect_ms < 10.0


def test_adaptive_sampler_applies_a_bonferroni_correction() -> None:
    sampler = AdaptiveSampler(alpha=0.002, initial_samples=10, batch=10, max_samples=50)
    assert sampler.looks_planned == 5
    assert sampler.alpha_adjusted == pytest.approx(0.002 / 5)
    assert sampler.alpha_adjusted < sampler.alpha
    conclusion = sampler.finish()
    assert conclusion.alpha_adjusted == pytest.approx(0.0004)


def test_adaptive_sampler_clamps_the_first_batch_to_a_small_budget() -> None:
    sampler = AdaptiveSampler(alpha=0.001, min_effect_ms=1.0, initial_samples=10, max_samples=6)
    assert sampler.initial_samples == 6
    assert sampler.looks_planned == 1
    assert sampler.next_batch_size() == 6
    rng = random.Random(2)
    conclusion = sampler.run(
        lambda count: [rng.gauss(10.0, 1.0) for _ in range(count)],
        lambda count: [rng.gauss(10.0, 1.0) for _ in range(count)],
    )
    assert conclusion.samples_used == 6
    assert conclusion.deliberate is False


def test_adaptive_sampler_reports_insufficient_data() -> None:
    sampler = AdaptiveSampler(alpha=0.001, min_effect_ms=1.0, max_samples=30)
    assert sampler.add_batch([1.0], [2.0]) is None
    conclusion = sampler.finish()
    assert conclusion.deliberate is False
    assert conclusion.reason == "insufficient_data"
    assert conclusion.samples_used == 1


def test_adaptive_sampler_rejects_invalid_configuration() -> None:
    with pytest.raises(ValueError):
        AdaptiveSampler(alpha=0.0)
    with pytest.raises(ValueError):
        AdaptiveSampler(alpha=1.0)
    with pytest.raises(ValueError):
        AdaptiveSampler(initial_samples=2)
    with pytest.raises(ValueError):
        AdaptiveSampler(max_samples=2)
    with pytest.raises(ValueError):
        AdaptiveSampler(trim=0.5)
    with pytest.raises(ValueError):
        AdaptiveSampler(min_effect_ms=-1.0)


def test_confidence_curve_grows_with_the_sample_size() -> None:
    rng = random.Random(3)
    baseline = [rng.gauss(12.0, 1.5) for _ in range(40)]
    probe = [rng.gauss(30.0, 1.5) for _ in range(40)]
    points = confidence_curve(baseline, probe, step=10)
    assert [point.n for point in points] == [10, 20, 30, 40]
    assert points[-1].p_value < points[0].p_value
    # The probe arm is slower, so t is negative and grows in magnitude with n.
    assert points[-1].t_stat < points[0].t_stat < 0
    for point in points:
        assert point.ci_low <= point.effect_ms <= point.ci_high


def test_null_calibration_is_seeded_and_acceptable() -> None:
    first = null_calibration(trials=30, seed=5, max_samples=40, min_effect_ms=10.0)
    second = null_calibration(trials=30, seed=5, max_samples=40, min_effect_ms=10.0)
    assert first.to_dict() == second.to_dict()
    assert first.rate <= 0.05
    assert first.acceptable is True
    with pytest.raises(ValueError):
        null_calibration(trials=0)
