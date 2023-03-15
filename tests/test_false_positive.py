"""False positive control: identical arms must almost never be called deliberate."""

from __future__ import annotations

import math
import random

from oracle.stats_engine import AdaptiveSampler, null_calibration


def test_hundred_null_trials_stay_below_five_percent() -> None:
    result = null_calibration(
        trials=100,
        seed=20230214,
        max_samples=60,
        min_effect_ms=10.0,
    )
    assert result.trials == 100
    assert result.false_positives <= 5
    assert result.rate <= 0.05
    assert result.acceptable is True


def test_engine_still_detects_a_real_shift_on_the_same_jitter() -> None:
    rng = random.Random(99)
    mu = math.log(10.0)
    detected = 0
    trials = 20
    for _ in range(trials):
        sampler = AdaptiveSampler(alpha=0.001, min_effect_ms=10.0, max_samples=60)
        conclusion = sampler.run(
            lambda count: [rng.lognormvariate(mu, 0.9) for _ in range(count)],
            lambda count: [rng.lognormvariate(mu, 0.9) + 40.0 for _ in range(count)],
        )
        detected += int(conclusion.deliberate)
    assert detected >= 18


def test_calibration_is_repeatable_for_a_fixed_seed() -> None:
    first = null_calibration(trials=25, seed=5, max_samples=40, min_effect_ms=10.0)
    second = null_calibration(trials=25, seed=5, max_samples=40, min_effect_ms=10.0)
    assert first.to_dict() == second.to_dict()
    assert first.rate == second.rate


def test_calibration_rejects_nonsense_parameters() -> None:
    import pytest

    with pytest.raises(ValueError):
        null_calibration(trials=0)
    with pytest.raises(ValueError):
        null_calibration(median_ms=0.0)
    with pytest.raises(ValueError):
        null_calibration(sigma=-1.0)
