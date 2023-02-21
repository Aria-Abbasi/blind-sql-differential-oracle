"""Structural response differential with volatile token normalisation.

Response bodies from the same endpoint differ for boring reasons: rotating CSRF tokens,
request ids, timestamps and row counters. This module removes those before comparing two
responses, so a one character boolean difference ("Invalid" vs "Valid") survives while a
rotating token does not.
"""

from __future__ import annotations

import html
import json
import math
import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import quote

VOLATILE_MARKER = "<volatile>"
JACCARD_THRESHOLD = 0.98
LEV_RATIO_THRESHOLD = 0.995

_SKIPPED_TAGS = frozenset({"script", "style", "noscript"})

# Attributes whose value names a field; when that name is volatile (for example
# name="csrf_token") the sibling value attribute is volatile too.
_VOLATILE_SLOT_ATTRIBUTES = (
    "name",
    "id",
    "for",
    "data-field",
    "data-name",
    "data-key",
    "property",
    "aria-label",
)

VOLATILE_ATTRIBUTES = frozenset(
    {
        "csrf",
        "csrf_token",
        "csrftoken",
        "csrfmiddlewaretoken",
        "_csrf",
        "nonce",
        "token",
        "_token",
        "authenticity_token",
        "session",
        "sessionid",
        "session_id",
        "request_id",
        "requestid",
        "trace_id",
        "x-request-id",
    }
)

VOLATILE_KEYS = frozenset(
    {
        "csrf",
        "csrf_token",
        "csrftoken",
        "nonce",
        "token",
        "access_token",
        "refresh_token",
        "authenticity_token",
        "session",
        "session_id",
        "sessionid",
        "request_id",
        "requestid",
        "trace_id",
        "issued_at",
        "expires_at",
        "created_at",
        "updated_at",
        "timestamp",
        "server_time",
        "signature",
        "etag",
    }
)

_NAMED_SECRET = re.compile(
    r"(?i)\b(csrf|csrf_token|csrftoken|nonce|token|authenticity_token|session|sessionid"
    r"|request_id|trace_id)\b\s*[=:]\s*[\"']?([A-Za-z0-9_\-+/=]{6,})"
)
_ISO_TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)
_UUID = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_HEX_ID = re.compile(r"\b(?=[0-9a-fA-F]*\d)[0-9a-fA-F]{12,}\b")
_LONG_NUMBER = re.compile(r"(?<![\w.])\d{5,}(?![\w.])")
_WHITESPACE = re.compile(r"\s+")
_WORD = re.compile(r"[A-Za-z0-9_]+(?:[.@/:-][A-Za-z0-9_]+)*")
_NUMBER = re.compile(r"^-?\d+(?:\.\d+)?$")


def is_volatile_value(value: str) -> bool:
    """True when a scalar looks like it changes between two identical requests."""
    if not value:
        return False
    if _ISO_TIMESTAMP.search(value) or _UUID.search(value):
        return True
    if _NAMED_SECRET.search(value):
        return True
    if _HEX_ID.search(value):
        return True
    return bool(_LONG_NUMBER.search(value))


def is_volatile_token(token: str) -> bool:
    """True when a normalised token should never count as a real difference."""
    if not token:
        return False
    if VOLATILE_MARKER in token or token == "volatile":
        return True
    return is_volatile_value(token)


def mask_volatile_text(text: str) -> str:
    """Replace volatile substrings with a stable marker and collapse whitespace."""
    if not text:
        return ""
    masked = _NAMED_SECRET.sub(lambda m: f"{m.group(1).lower()}={VOLATILE_MARKER}", text)
    masked = _ISO_TIMESTAMP.sub(VOLATILE_MARKER, masked)
    masked = _UUID.sub(VOLATILE_MARKER, masked)
    masked = _HEX_ID.sub(VOLATILE_MARKER, masked)
    masked = _LONG_NUMBER.sub(VOLATILE_MARKER, masked)
    masked = _WHITESPACE.sub(" ", masked)
    return masked.strip()


def tokenize(text: str) -> list[str]:
    """Split a normalised string into comparable word tokens."""
    return [match.group(0).lower() for match in _WORD.finditer(text)]


@dataclass(frozen=True)
class NormalisedDocument:
    """A response body reduced to a token multiset plus a canonical string."""

    text: str
    tokens: tuple[str, ...]
    counts: Mapping[str, int] = field(default_factory=dict, compare=False, repr=False)

    def __len__(self) -> int:
        return len(self.tokens)

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "token_count": len(self.tokens),
            "unique_tokens": len(set(self.tokens)),
        }


class _NormalisingParser(HTMLParser):
    """HTMLParser that keeps markup tokens and drops volatile payloads."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.tokens: list[str] = []
        self._skip: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        if lowered in _SKIPPED_TAGS:
            self._skip.append(lowered)
            return
        if self._skip:
            return
        self._emit_tag(lowered, attrs)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        if lowered in _SKIPPED_TAGS or self._skip:
            return
        self._emit_tag(lowered, attrs)
        self.tokens.append(f"end:{lowered}")

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if lowered in _SKIPPED_TAGS:
            if self._skip:
                self._skip.pop()
            return
        if self._skip:
            return
        self.tokens.append(f"end:{lowered}")

    def handle_data(self, data: str) -> None:
        if self._skip:
            return
        masked = mask_volatile_text(data)
        if not masked:
            return
        for word in tokenize(masked):
            self.tokens.append(f"w:{word}")

    def handle_comment(self, data: str) -> None:
        """Comments are never part of a rendered response."""

    def handle_decl(self, decl: str) -> None:
        """The doctype does not change between two probes."""

    def handle_pi(self, data: str) -> None:
        """Processing instructions are ignored."""

    def _emit_tag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tokens.append(f"tag:{tag}")
        slot_is_volatile = any(
            (value or "").strip().lower() in VOLATILE_ATTRIBUTES
            for name, value in attrs
            if name.lower() in _VOLATILE_SLOT_ATTRIBUTES
        )
        for name, value in attrs:
            self._attribute_token(name, value, slot_is_volatile=slot_is_volatile)

    def _attribute_token(
        self, name: str, value: str | None, *, slot_is_volatile: bool = False
    ) -> None:
        lowered = name.lower()
        raw = value or ""
        if lowered in VOLATILE_ATTRIBUTES or is_volatile_value(raw):
            self.tokens.append(f"attr:{lowered}={VOLATILE_MARKER}")
            return
        if slot_is_volatile and lowered in {"value", "data-value", "content"}:
            self.tokens.append(f"attr:{lowered}={VOLATILE_MARKER}")
            return
        masked = mask_volatile_text(raw).lower()
        self.tokens.append(f"attr:{lowered}={masked}")


def normalise_html(text: str) -> NormalisedDocument:
    """Parse HTML and return its token multiset plus a canonical token string."""
    if not isinstance(text, str):
        raise TypeError("normalise_html expects a string")
    parser = _NormalisingParser()
    parser.feed(text)
    parser.close()
    tokens = tuple(parser.tokens)
    return NormalisedDocument(
        text=" ".join(tokens),
        tokens=tokens,
        counts=dict(Counter(tokens)),
    )


def _normalise_json_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if name.lower() in VOLATILE_KEYS:
                out[name] = VOLATILE_MARKER
            else:
                out[name] = _normalise_json_value(item)
        return out
    if isinstance(value, (list, tuple)):
        return [_normalise_json_value(item) for item in value]
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, str):
        return mask_volatile_text(value)
    if isinstance(value, int):
        return VOLATILE_MARKER if abs(value) >= 100000 else value
    if isinstance(value, float):
        if not math.isfinite(value):
            return VOLATILE_MARKER
        return VOLATILE_MARKER if abs(value) >= 100000 else value
    return mask_volatile_text(str(value))


def normalise_json(obj: Any) -> str:
    """Return canonical JSON with volatile scalars replaced and keys sorted."""
    return json.dumps(
        _normalise_json_value(obj),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )


def _counter_of(value: Any) -> Counter[str]:
    if isinstance(value, NormalisedDocument):
        return Counter(value.tokens)
    if isinstance(value, Counter):
        return value
    if isinstance(value, str):
        return Counter(tokenize(mask_volatile_text(value)))
    if isinstance(value, Mapping):
        return Counter(dict(value))
    if isinstance(value, Iterable):
        return Counter(value)
    raise TypeError(f"cannot build a token counter from {type(value).__name__}")


def _text_of(value: Any) -> str:
    if isinstance(value, NormalisedDocument):
        return value.text
    if isinstance(value, str):
        return mask_volatile_text(value)
    if isinstance(value, (Mapping, list, tuple)):
        return normalise_json(value)
    if isinstance(value, Iterable):
        return " ".join(str(item) for item in value)
    return str(value)


def jaccard(a: Any, b: Any) -> float:
    """Multiset Jaccard index: sum(min counts) / sum(max counts)."""
    left, right = _counter_of(a), _counter_of(b)
    if not left and not right:
        return 1.0
    intersection = sum((left & right).values())
    union = sum((left | right).values())
    if union == 0:
        return 1.0
    return intersection / union


MAX_COMPARE_CHARS = 4096
WINDOW_TAIL_CHARS = 512


def levenshtein(a: str, b: str, max_distance: int | None = None) -> int:
    """Banded edit distance that never evaluates cells outside the budget.

    Only the diagonal band of width max_distance is computed, which is what makes a
    comparison of two large documents bounded: the work is O(len x max_distance) and the
    loop returns max_distance + 1 as soon as every cell in a row exceeds the budget.
    Callers comparing untrusted text must supply max_distance; without one the band
    degenerates to the full matrix.
    """
    if not isinstance(a, str) or not isinstance(b, str):
        raise TypeError("levenshtein expects two strings")
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    if max_distance is None:
        max_distance = max(len(a), len(b))
    if max_distance < 0:
        raise ValueError("max_distance must not be negative")
    if len(a) - len(b) > max_distance:
        return max_distance + 1

    rows, cols = len(a), len(b)
    sentinel = max_distance + 1
    band = max_distance
    previous = [sentinel] * (cols + 1)
    for column in range(0, min(cols, band) + 1):
        previous[column] = column

    for row in range(1, rows + 1):
        current = [sentinel] * (cols + 1)
        low = max(1, row - band)
        high = min(cols, row + band)
        if low == 1:
            current[0] = row
        best = sentinel
        left_char = a[row - 1]
        for column in range(low, high + 1):
            cost = 0 if left_char == b[column - 1] else 1
            value = min(
                previous[column] + 1,
                current[column - 1] + 1,
                previous[column - 1] + cost,
            )
            if value > sentinel:
                value = sentinel
            current[column] = value
            if value < best:
                best = value
        if best > max_distance:
            return sentinel
        previous = current

    result = previous[cols]
    return result if result <= max_distance else sentinel


def comparison_window(text: str) -> tuple[str, bool]:
    """Return the bounded head+tail slice used for edit distance, and whether it was cut."""
    if len(text) <= MAX_COMPARE_CHARS:
        return text, False
    head = MAX_COMPARE_CHARS - WINDOW_TAIL_CHARS
    return text[:head] + "\u2026" + text[-WINDOW_TAIL_CHARS:], True


@dataclass(frozen=True)
class SimilarityProfile:
    """Structural comparison of one baseline/probe response pair."""

    jaccard: float
    lev_ratio: float
    added_tokens: tuple[str, ...]
    removed_tokens: tuple[str, ...]
    verdict: str
    reasons: tuple[str, ...] = ()

    @property
    def changed(self) -> bool:
        return self.verdict == "changed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "jaccard": round(self.jaccard, 6),
            "lev_ratio": round(self.lev_ratio, 6),
            "added_tokens": list(self.added_tokens),
            "removed_tokens": list(self.removed_tokens),
            "verdict": self.verdict,
            "reasons": list(self.reasons),
        }


def similarity_profile(baseline: Any, probe: Any) -> SimilarityProfile:
    """Compare two normalised documents and decide whether the response changed."""
    left, right = _counter_of(baseline), _counter_of(probe)
    left_text, right_text = _text_of(baseline), _text_of(probe)
    overlap = jaccard(left, right)
    left_window, left_cut = comparison_window(left_text)
    right_window, right_cut = comparison_window(right_text)
    longest = max(len(left_window), len(right_window), 1)
    budget = max(8, int((1.0 - LEV_RATIO_THRESHOLD) * longest) + 1)
    distance = levenshtein(left_window, right_window, max_distance=budget)
    # distance > budget implies 1 - distance/longest < LEV_RATIO_THRESHOLD, so the ratio is
    # pinned to zero instead of being reported as a fraction we never computed.
    ratio = 0.0 if distance > budget else 1.0 - distance / longest
    added = tuple(
        sorted({token for token in (right - left) if not is_volatile_token(token)})
    )
    removed = tuple(
        sorted({token for token in (left - right) if not is_volatile_token(token)})
    )
    reasons: list[str] = []
    if ratio < LEV_RATIO_THRESHOLD:
        reasons.append("revision_ratio")
    if overlap < JACCARD_THRESHOLD:
        reasons.append("token_overlap")
    if added:
        reasons.append("added_tokens")
    if removed:
        reasons.append("removed_tokens")
    verdict = "changed" if reasons else "stable"
    if left_cut or right_cut:
        # Informational only: a windowed comparison must never turn a stable verdict into a
        # change on its own, or every page larger than the window would look modified.
        reasons.append("windowed_comparison")
    return SimilarityProfile(
        jaccard=overlap,
        lev_ratio=ratio,
        added_tokens=added,
        removed_tokens=removed,
        verdict=verdict,
        reasons=tuple(reasons),
    )


def compare_json(baseline: Any, probe: Any) -> SimilarityProfile:
    """Compare two JSON documents after canonicalisation."""
    return similarity_profile(normalise_json(baseline), normalise_json(probe))


MIN_ECHO_LENGTH = 3


def mask_echoed_values(text: str, values: Sequence[str]) -> str:
    """Mask values the caller injected so their echo is not counted as a difference.

    A search page that prints the query back would otherwise look structurally different for
    every payload, including the ones whose predicate is false. Both the injected value and
    its benign baseline counterpart are masked, so the comparison sees the field but not its
    content. Values shorter than three characters are skipped: masking them would rewrite
    unrelated numbers all over the page.
    """
    if not values:
        return text
    ordered = sorted({value for value in values if value and len(value) >= MIN_ECHO_LENGTH},
                     key=len, reverse=True)
    masked = text
    for value in ordered:
        variants = {
            value,
            html.escape(value),
            quote(value, safe=""),
            quote(quote(value, safe=""), safe=""),
        }
        for variant in sorted(variants, key=len, reverse=True):
            if variant:
                masked = masked.replace(variant, VOLATILE_MARKER)
    return masked


def structural_difference(
    baseline_text: str,
    probe_text: str,
    *,
    ignore_values: Sequence[str] = (),
) -> SimilarityProfile:
    """Compare two raw response bodies, normalising JSON when both parse as JSON."""
    base = mask_echoed_values(baseline_text, ignore_values)
    probe = mask_echoed_values(probe_text, ignore_values)
    left_json = _try_json(base)
    right_json = _try_json(probe)
    if left_json is not None and right_json is not None:
        return compare_json(left_json, right_json)
    return similarity_profile(normalise_html(base), normalise_html(probe))


def _try_json(text: str) -> Any | None:
    stripped = text.strip()
    if not stripped or stripped[0] not in "{[":
        return None
    try:
        return json.loads(stripped)
    except (json.JSONDecodeError, ValueError):
        return None


def token_summary(tokens: Sequence[str], limit: int = 10) -> list[str]:
    """Most common tokens, used by the console hover cards."""
    if limit < 1:
        raise ValueError("limit must be at least 1")
    return [token for token, _ in Counter(tokens).most_common(limit)]
