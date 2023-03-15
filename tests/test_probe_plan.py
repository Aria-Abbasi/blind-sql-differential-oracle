"""Probe planning: pairs, encodings, fingerprints and validation."""

from __future__ import annotations

import pytest

from oracle.errors import InvalidRequest, PlanError
from oracle.probe_plan import (
    DEFAULT_ENCODINGS,
    DEFAULT_TEMPLATES,
    ENCODINGS,
    build_plan,
    encode_payload,
    encoding_catalogue,
    plan_from_payloads,
    template_catalogue,
)


def test_default_plan_contains_complete_pairs() -> None:
    plan = build_plan()
    assert len(plan) == 2 * len(DEFAULT_TEMPLATES)
    pairs = plan.pairs()
    assert len(pairs) == len(DEFAULT_TEMPLATES)
    for truth_probe, false_probe in pairs:
        assert truth_probe.template == false_probe.template
        assert truth_probe.encoding == false_probe.encoding
        assert truth_probe.truth is True
        assert false_probe.truth is False
        assert truth_probe.probe_id != false_probe.probe_id
    assert plan.templates == tuple(DEFAULT_TEMPLATES)
    assert plan.encodings == DEFAULT_ENCODINGS


def test_plan_fingerprint_is_stable_and_content_addressed() -> None:
    first = build_plan(templates=["and_true"], encodings=["raw"])
    second = build_plan(templates=["and_true"], encodings=["raw"])
    assert first.fingerprint() == second.fingerprint()
    other = build_plan(templates=["or_true"], encodings=["raw"])
    assert other.fingerprint() != first.fingerprint()
    assert len(first.fingerprint()) == 64


def test_encodings_transform_the_payload() -> None:
    payload = "' AND 1=1 -- "
    assert encode_payload(payload, "raw") == payload
    assert encode_payload(payload, "url") == "%27%20AND%201%3D1%20--%20"
    assert encode_payload(payload, "double_url") == (
        "%2527%2520AND%25201%253D1%2520--%2520"
    )
    assert encode_payload(payload, "comment_space") == "'/**/AND/**/1=1/**/--/**/"
    assert encode_payload(payload, "case_upper") == payload.upper()
    assert encode_payload(payload, "case_alt") == "' aNd 1=1 -- "
    with pytest.raises(PlanError):
        encode_payload(payload, "rot13")


def test_max_probes_keeps_whole_pairs() -> None:
    plan = build_plan(max_probes=5)
    assert len(plan) == 4
    assert len(plan.pairs()) == 2
    with pytest.raises(PlanError):
        build_plan(max_probes=1)
    with pytest.raises(PlanError):
        build_plan(max_probes=1000)


def test_unknown_template_and_encoding_are_rejected() -> None:
    with pytest.raises(PlanError) as excinfo:
        build_plan(templates=["nope"])
    assert "or_true" in str(excinfo.value.details["valid"])
    with pytest.raises(PlanError):
        build_plan(encodings=["base64"])


def test_plan_from_payloads_preserves_order_and_validates() -> None:
    plan = plan_from_payloads(["' AND 1=1 -- ", "' AND 1=2 -- "])
    assert [probe.payload for probe in plan.probes] == ["' AND 1=1 -- ", "' AND 1=2 -- "]
    assert all(probe.template == "custom" for probe in plan.probes)
    with pytest.raises(InvalidRequest):
        plan_from_payloads([])
    with pytest.raises(InvalidRequest):
        plan_from_payloads(["   "])
    with pytest.raises(InvalidRequest):
        plan_from_payloads(["x" * 500])
    with pytest.raises(InvalidRequest):
        plan_from_payloads(["line\nbreak"])


def test_catalogues_cover_every_default() -> None:
    templates = template_catalogue()
    assert {item["name"] for item in templates} == set(DEFAULT_TEMPLATES)
    for item in templates:
        assert item["true_payload"] and item["false_payload"]
        assert item["true_payload"] != item["false_payload"]
    encodings = encoding_catalogue()
    assert [item["name"] for item in encodings] == list(ENCODINGS)
    assert all(item["description"] for item in encodings)
