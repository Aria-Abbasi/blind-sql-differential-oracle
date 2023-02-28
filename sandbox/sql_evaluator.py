"""A tiny boolean SQL expression evaluator used by the vulnerable sandbox.

The sandbox never splices caller input into SQL. It parses the boolean expression a classic
quote-breakout payload would add to a WHERE clause, evaluates that expression here, and then
runs a parameterised query whose shape depends on the result. The target stays vulnerable by
design (the response time and the result set change) while the host stays safe from injection.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

TRUE_WORDS = {"true", "t", "yes"}
FALSE_WORDS = {"false", "f", "no", "null"}

_TOKEN_RE = re.compile(
    r"""\s*(?:(?P<number>\d+(?:\.\d+)?)|(?P<string>'(?:[^']|'')*'|"(?:[^"]|"")*")|(?P<operator><=|>=|<>|!=|=|<|>)|(?P<paren>[()])|(?P<identifier>[A-Za-z_][A-Za-z0-9_]*))""",
    re.VERBOSE,
)
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_LEADING_CONNECTOR = re.compile(r"^(?:AND|OR)\b", re.IGNORECASE)
_USER_ID = re.compile(r"^(\d+)\s*(.*)$", re.DOTALL)
_INJECTION_MARKER = re.compile(r"['\"]|--|#|/\*")


class ExpressionError(ValueError):
    """Raised when a payload contains something this grammar cannot evaluate."""


@dataclass(frozen=True)
class Token:
    kind: str
    value: str


def sanitise_payload(payload: str) -> str:
    """Decode transport encoding, unwrap inline comments and normalise whitespace."""
    text = payload
    for _ in range(2):
        if "%" not in text:
            break
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    text = text.replace("/**/", " ")
    text = _BLOCK_COMMENT.sub(" ", text)
    return text


def cut_comment(text: str) -> str:
    """Everything after a SQL line comment marker is not part of the predicate."""
    cut = len(text)
    for marker in ("--", "#"):
        index = text.find(marker)
        if index != -1:
            cut = min(cut, index)
    return text[:cut]


def tokenize(text: str) -> list[Token]:
    """Split a predicate into numbers, strings, operators, parentheses and identifiers."""
    tokens: list[Token] = []
    position = 0
    length = len(text)
    while position < length:
        match = _TOKEN_RE.match(text, position)
        if match is None:
            if text[position:].strip() == "":
                break
            raise ExpressionError(f"unexpected character at offset {position}")
        position = match.end()
        kind = match.lastgroup or ""
        tokens.append(Token(kind, match.group(kind)))
    return tokens


def _unescape_quoted(raw: str) -> str:
    quote_char = raw[0]
    body = raw[1:-1]
    return body.replace(quote_char * 2, quote_char)


def _coerce_pair(left: object, right: object) -> tuple[object, object]:
    if isinstance(left, float) and isinstance(right, float):
        return left, right
    try:
        return float(str(left)), float(str(right))
    except (TypeError, ValueError):
        return str(left), str(right)


def _compare(left: object, right: object, operator: str) -> bool:
    left_value, right_value = _coerce_pair(left, right)
    if operator == "=":
        return bool(left_value == right_value)
    if operator in {"<>", "!="}:
        return bool(left_value != right_value)
    if operator == "<":
        return bool(left_value < right_value)
    if operator == ">":
        return bool(left_value > right_value)
    if operator == "<=":
        return bool(left_value <= right_value)
    if operator == ">=":
        return bool(left_value >= right_value)
    raise ExpressionError(f"unknown operator {operator!r}")


class _Parser:
    """Recursive descent parser for the AND/OR/NOT/comparison subset."""

    def __init__(self, tokens: list[Token]) -> None:
        self._tokens = tokens
        self._index = 0

    def parse(self) -> bool:
        value = self._parse_or()
        if self._peek() is not None:
            raise ExpressionError("trailing tokens after a complete expression")
        return value

    def _peek(self) -> Token | None:
        if self._index >= len(self._tokens):
            return None
        return self._tokens[self._index]

    def _take(self) -> Token:
        token = self._peek()
        if token is None:
            raise ExpressionError("unexpected end of expression")
        self._index += 1
        return token

    def _accept_keyword(self, *words: str) -> str | None:
        token = self._peek()
        if token is not None and token.kind == "identifier" and token.value.upper() in words:
            self._index += 1
            return token.value.upper()
        return None

    def _parse_or(self) -> bool:
        value = self._parse_and()
        while self._accept_keyword("OR"):
            right = self._parse_and()
            value = bool(value) or bool(right)
        return value

    def _parse_and(self) -> bool:
        value = self._parse_not()
        while self._accept_keyword("AND"):
            right = self._parse_not()
            value = bool(value) and bool(right)
        return value

    def _parse_not(self) -> bool:
        if self._accept_keyword("NOT"):
            return not self._parse_not()
        return self._parse_primary()

    def _parse_primary(self) -> bool:
        token = self._peek()
        if token is None:
            raise ExpressionError("empty expression")
        if token.kind == "paren" and token.value == "(":
            self._take()
            value = self._parse_or()
            closing = self._peek()
            if closing is None or closing.kind != "paren" or closing.value != ")":
                raise ExpressionError("missing closing parenthesis")
            self._take()
            return value
        left = self._parse_operand()
        operator = self._peek()
        if operator is not None and operator.kind == "operator":
            self._take()
            right = self._parse_operand()
            return _compare(left, right, operator.value)
        return _truthy(left)

    def _parse_operand(self) -> object:
        token = self._take()
        if token.kind == "number":
            return float(token.value)
        if token.kind == "string":
            return _unescape_quoted(token.value)
        if token.kind == "identifier":
            upper = token.value.upper()
            if upper == "TRUE":
                return True
            if upper in {"FALSE", "NULL"}:
                return False
            return token.value
        raise ExpressionError(f"unexpected token {token.value!r}")


def _truthy(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, float):
        return value != 0.0
    text = str(value).strip().lower()
    if text in TRUE_WORDS:
        return True
    if text in FALSE_WORDS or text == "":
        return False
    try:
        return float(text) != 0.0
    except ValueError:
        return True


def evaluate_expression(text: str) -> bool:
    """Evaluate a boolean predicate, raising ExpressionError when it cannot be parsed."""
    tokens = tokenize(text)
    if not tokens:
        raise ExpressionError("empty expression")
    return _Parser(tokens).parse()


@dataclass(frozen=True)
class ProbeOutcome:
    """What the sandbox decided to do with one probe value."""

    truth: bool | None
    rule: str
    predicate: str | None = None

    @property
    def is_injection(self) -> bool:
        return self.rule in {"boolean_true", "boolean_false"}


def extract_predicate(payload: str) -> str | None:
    """Return the boolean predicate a quote-breakout payload would splice into SQL."""
    if not _INJECTION_MARKER.search(payload):
        return None
    text = cut_comment(sanitise_payload(payload))
    quote_index = min(
        (index for index in (text.find("'"), text.find('"')) if index != -1),
        default=None,
    )
    if quote_index is not None:
        text = text[quote_index + 1 :]
    text = text.strip().lstrip(")").strip()
    connector = _LEADING_CONNECTOR.match(text)
    if connector:
        text = text[connector.end() :].lstrip()
    return text or None


def evaluate_probe(payload: str) -> ProbeOutcome:
    """Classify a query value and, when it is an injection attempt, evaluate its predicate."""
    if not payload.strip():
        return ProbeOutcome(truth=None, rule="empty")
    if not _INJECTION_MARKER.search(payload):
        return ProbeOutcome(truth=None, rule="not_an_injection")
    predicate = extract_predicate(payload)
    if predicate is None:
        return ProbeOutcome(truth=None, rule="unparsable")
    try:
        truth = evaluate_expression(predicate)
    except ExpressionError:
        return ProbeOutcome(truth=None, rule="unparsable", predicate=predicate)
    return ProbeOutcome(
        truth=truth,
        rule="boolean_true" if truth else "boolean_false",
        predicate=predicate,
    )


def evaluate_user_probe(value: str) -> tuple[int | None, bool | None, str]:
    """Split a /user?id value into an integer id plus an optional boolean predicate."""
    text = cut_comment(sanitise_payload(value)).strip()
    match = _USER_ID.match(text)
    if match is None:
        return (None, None, "unparsable")
    user_id = int(match.group(1))
    remainder = match.group(2).strip()
    connector = remainder.upper()
    if connector.startswith("AND"):
        remainder = remainder[3:].strip()
    elif connector.startswith("OR"):
        remainder = remainder[2:].strip()
    if not remainder:
        return (user_id, None, "plain")
    try:
        return (user_id, evaluate_expression(remainder), "boolean")
    except ExpressionError:
        return (user_id, None, "unparsable")
