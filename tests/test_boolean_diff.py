"""Structural differential: volatile masking, edit distance and verdicts."""

from __future__ import annotations

import pytest

from oracle.boolean_diff import (
    MIN_ECHO_LENGTH,
    VOLATILE_MARKER,
    compare_json,
    jaccard,
    levenshtein,
    mask_echoed_values,
    normalise_html,
    normalise_json,
    similarity_profile,
    structural_difference,
    tokenize,
)

CSRF_A = '<form><input type="hidden" name="csrf_token" value="Q7xLm2PzRt9"><b>ok</b></form>'
CSRF_B = '<form><input type="hidden" name="csrf_token" value="Zz8YyN7mKw1"><b>ok</b></form>'


def test_rotating_csrf_value_keeps_the_response_stable() -> None:
    left = normalise_html(CSRF_A)
    right = normalise_html(CSRF_B)
    assert left.tokens == right.tokens
    assert "attr:value=<volatile>" in left.tokens
    profile = similarity_profile(left, right)
    assert profile.verdict == "stable"
    assert profile.jaccard == 1.0
    assert profile.lev_ratio == 1.0


def test_timestamps_uuids_and_request_ids_are_masked() -> None:
    left = normalise_html(
        '<div data-request-id="b1946ac9-1b6f-4c1e-9d34-1b3b6f0e9a12">'
        '<time datetime="2023-02-14T14:30:00Z">2023-02-14T14:30:00Z</time></div>'
    )
    right = normalise_html(
        '<div data-request-id="c2946ac9-4b6f-4c1e-9d34-1b3b6f0e9a99">'
        '<time datetime="2023-03-01T09:00:00Z">2023-03-01T09:00:00Z</time></div>'
    )
    assert left.tokens == right.tokens
    assert similarity_profile(left, right).verdict == "stable"


def test_one_character_boolean_difference_is_detected() -> None:
    left = normalise_html("<div><p>Invalid credentials</p><span>2 results</span></div>")
    right = normalise_html("<div><p>Valid credentials</p><span>2 results</span></div>")
    profile = similarity_profile(left, right)
    assert profile.verdict == "changed"
    assert "w:valid" in profile.added_tokens
    assert "w:invalid" in profile.removed_tokens
    assert profile.jaccard < 0.98


def test_script_style_and_comments_are_ignored() -> None:
    left = normalise_html("<div>ok<script>var secret = 41;</script><!-- note --></div>")
    right = normalise_html("<div>ok</div>")
    assert left.tokens == right.tokens
    assert "secret" not in " ".join(left.tokens)


def test_json_canonicalisation_is_key_order_independent() -> None:
    left = {"b": 1, "a": {"y": 2, "x": 3}}
    right = {"a": {"x": 3, "y": 2}, "b": 1}
    assert normalise_json(left) == normalise_json(right)


def test_json_masks_volatile_scalars_but_keeps_real_ones() -> None:
    document = {
        "issued_at": "2023-02-14T14:30:00Z",
        "request_id": "b1946ac9-1b6f-4c1e-9d34-1b3b6f0e9a12",
        "counter": 123456,
        "id": 7,
        "name": "aria",
        "roles": ["admin", "editor"],
    }
    canonical = normalise_json(document)
    assert canonical.count(VOLATILE_MARKER) == 3
    assert '"id":7' in canonical
    assert '"name":"aria"' in canonical
    assert '"roles":["admin","editor"]' in canonical


def test_compare_json_ignores_volatility_but_catches_a_role_change() -> None:
    left = {"id": 7, "role": "user", "issued_at": "2023-02-14T14:30:00Z"}
    right = {"id": 7, "role": "user", "issued_at": "2023-03-01T09:00:00Z"}
    assert compare_json(left, right).verdict == "stable"
    assert compare_json(left, {"id": 7, "role": "admin"}).verdict == "changed"


def test_levenshtein_known_values_and_early_exit() -> None:
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("", "abc") == 3
    assert levenshtein("abc", "abc") == 0
    assert levenshtein("flaw", "lawn") == 2
    assert levenshtein("kitten", "sitting", max_distance=2) == 3
    assert levenshtein("abcdef", "uvwxyz", max_distance=1) == 2


def test_levenshtein_is_symmetric_and_bounded() -> None:
    pairs = [("alpha", "alphabet"), ("", "x"), ("token", "taken"), ("abc", "xyz")]
    for left, right in pairs:
        distance = levenshtein(left, right)
        assert distance == levenshtein(right, left)
        assert distance <= max(len(left), len(right))
    with pytest.raises(TypeError):
        levenshtein("a", 1)  # type: ignore[arg-type]


def test_jaccard_is_a_multiset_ratio() -> None:
    assert jaccard("a a b", "a b b") == pytest.approx(0.5)
    assert jaccard("a b", "a b") == 1.0
    assert jaccard("a b", "c d") == 0.0
    assert jaccard("", "") == 1.0


def test_similarity_profile_reports_added_and_removed_tokens() -> None:
    left = normalise_html("<ul><li>alpha</li><li>beta</li></ul>")
    right = normalise_html("<ul><li>alpha</li><li>gamma</li></ul>")
    profile = similarity_profile(left, right)
    assert profile.verdict == "changed"
    assert "w:gamma" in profile.added_tokens
    assert "w:beta" in profile.removed_tokens
    assert "token_overlap" in profile.reasons


def test_echoed_payload_is_masked_before_comparison() -> None:
    baseline = '<form><input name="q" value="zzz"></form><p>results: 0</p>'
    probe = '<form><input name="q" value="\' OR 1=1 -- "></form><p>results: 0</p>'
    masked = structural_difference(
        baseline, probe, ignore_values=("zzz", "' OR 1=1 -- ")
    )
    assert masked.verdict == "stable"
    unmasked = structural_difference(baseline, probe)
    assert unmasked.verdict == "changed"


def test_short_echo_values_are_not_masked() -> None:
    assert MIN_ECHO_LENGTH == 3
    assert mask_echoed_values("page 1 of 12", ("1",)) == "page 1 of 12"
    assert mask_echoed_values("page 42 of 12", ("42",)) == "page 42 of 12"
    assert mask_echoed_values("page 123 of 12", ("123",)) == f"page {VOLATILE_MARKER} of 12"


def test_tokenize_lowercases_and_keeps_identifiers() -> None:
    assert tokenize("User-Agent 42") == ["user-agent", "42"]
