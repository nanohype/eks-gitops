#!/usr/bin/env python3
"""No ratio in a rule or on a board divides by a rate floored with clamp_min.

WHY THIS EXISTS

An SLO ratio divides by an event rate, and a window with no events divides by
zero. `clamp_min(sum(rate(total[w])), 0.001)` reads as the guard against that and
is a floor under the rate instead: wherever the window's rate is below 0.001/s,
fewer than 3.6 events an hour, the floor replaces it. A bad-event ratio
(`errors / total`) then reads smaller than it is, and a good-event ratio
(`1 - good / total`) larger. An operator reconciling once every half hour, every
reconcile inside a second, reads as 44% slow, and a five-minute window with no
reconcile in it as 100% slow, so a latency burn pages; one reconciling once an
hour with 2% of them failing reads as 0.6%, and a 1% error objective files no
ticket. Nothing else shows it. The expression parses, and a rule with a
minimum-traffic gate of about one event a minute never reaches the floor.

Such a ratio divides by `(sum(rate(total[w])) > 0)` instead: a window with no
events has no ratio, and one with any has its true ratio. An unguarded divisor is
not a finding: a window with no events gives 0/0, a NaN, which a board leaves
blank and no threshold passes.

WHAT IT CHECKS

Every PromQL expression a root renders, read out of `kustomize build` of each
root applicationsets/dashboards.yaml delivers (dashboard_roots): each alert
rule's query, and each query on a board whose JSON is in this tree. A board
imported by its grafana.com id is not, so it is not read. A division is a
finding when its divisor, under any vector matching and parentheses, is a
`clamp_min` whose first argument reads a range: a range selector or a subquery,
which is what makes it a rate over a window. A `clamp_min` over an instant
value, such as a budget or a count, floors something that is not a rate, and a
`clamp_min` that is not a divisor, such as a remaining budget floored at zero,
divides nothing.

Expressions are tokenized, not matched: quoted label values cannot open or close
a parenthesis, and a divisor is found by its brackets, not by its spelling.

A tree whose roots render no expression at all stops the gate with CANNOT_RUN:
a gate that read nothing has not passed.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterator, Sequence
from typing import Any, NamedTuple

import dashboard_roots
import gatelib
import yaml

RULE_GROUP = "GrafanaAlertRuleGroup"
BOARD = "GrafanaDashboard"

# The bound on each root's kustomize build. A build that runs out of it has
# produced nothing to read.
RENDER_TIMEOUT = 120

# A token: a quoted string (so a label value cannot open or close anything), a
# word, a bracket, or any other single character.
TOKEN = re.compile(
    r"""(?P<string>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`)"""
    r"""|(?P<word>[A-Za-z_:][A-Za-z0-9_:]*)"""
    r"""|(?P<space>\s+)"""
    r"""|(?P<other>.)""",
    re.S,
)
OPENS = {"(": ")", "[": "]", "{": "}"}
MATCHING = ("on", "ignoring")
GROUPING = ("group_left", "group_right")


class Token(NamedTuple):
    kind: str
    text: str
    # Where it sits in the expression, so a finding quotes the divisor as written.
    start: int = 0
    end: int = 0


class Expression(NamedTuple):
    """A PromQL expression a root renders, and where it sits."""

    where: str
    expr: str


def tokens(expr: str) -> list[Token]:
    """`expr` as tokens, white space dropped."""
    out = []
    for m in TOKEN.finditer(expr):
        kind = str(m.lastgroup)
        if kind != "space":
            out.append(Token(kind, m.group(), m.start(), m.end()))
    return out


def closing(toks: Sequence[Token], start: int) -> int:
    """The index of the bracket closing the one at `start`, or len(toks) if none does."""
    depth = 0
    for i in range(start, len(toks)):
        if toks[i].kind != "other":
            continue
        if toks[i].text in OPENS:
            depth += 1
        elif toks[i].text in OPENS.values():
            depth -= 1
            if depth == 0:
                return i
    return len(toks)


def skip_modifiers(toks: Sequence[Token], i: int) -> int:
    """The index past the vector matching after a binary operator at `i - 1`."""
    for words in (MATCHING, GROUPING):
        if i < len(toks) and toks[i].kind == "word" and toks[i].text in words:
            i += 1
            if i < len(toks) and toks[i].text == "(":
                i = closing(toks, i) + 1
    return i


def reads_a_range(toks: Sequence[Token]) -> bool:
    """Whether a range selector or a subquery is among `toks`."""
    return any(t.kind == "other" and t.text == "[" for t in toks)


def unwrap(toks: Sequence[Token], j: int) -> int:
    """The index of the operand at `j`, past each pair of parentheses wrapping it whole."""
    while j < len(toks) and toks[j].text == "(":
        inner = j + 1
        if inner < len(toks) and toks[inner].text == "(":
            last = closing(toks, inner)
        elif inner + 1 < len(toks) and toks[inner].kind == "word" and toks[inner + 1].text == "(":
            last = closing(toks, inner + 1)
        else:
            return j
        if last + 1 != closing(toks, j):
            return j
        j = inner
    return j


def first_argument(call: Sequence[Token]) -> Sequence[Token]:
    """The tokens of a call's first argument, `call` being those between its parentheses."""
    depth = 0
    for k, t in enumerate(call):
        if t.kind == "other" and t.text in OPENS:
            depth += 1
        elif t.kind == "other" and t.text in OPENS.values():
            depth -= 1
        elif t.text == "," and depth == 0:
            return call[:k]
    return call


def floored_divisors(expr: str) -> list[str]:
    """Each divisor in `expr` that is a clamp_min over a range, as written."""
    toks = tokens(expr)
    found = []
    for i, tok in enumerate(toks):
        if tok.kind != "other" or tok.text != "/":
            continue
        j = unwrap(toks, skip_modifiers(toks, i + 1))
        if j + 1 >= len(toks) or toks[j].text != "clamp_min" or toks[j + 1].text != "(":
            continue
        close = closing(toks, j + 1)
        if reads_a_range(first_argument(toks[j + 2 : close])):
            found.append(expr[toks[j].start : toks[min(close, len(toks) - 1)].end])
    return found


def walk(node: Any) -> Iterator[str]:
    """Every `expr` string under `node`, a board's JSON."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "expr" and isinstance(value, str):
                yield value
            else:
                yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def expressions(root: dashboard_roots.Root, docs: Sequence[dict]) -> list[Expression]:
    """Every PromQL expression `docs`, `root`'s render, holds."""
    out = []
    for doc in docs:
        name = (doc.get("metadata") or {}).get("name")
        spec = doc.get("spec") or {}
        if doc.get("kind") == RULE_GROUP:
            for rule in spec.get("rules") or []:
                for query in rule.get("data") or []:
                    expr = (query.get("model") or {}).get("expr")
                    if isinstance(expr, str):
                        title = rule.get("title", "<untitled>")
                        out.append(Expression(f"{root.name} {RULE_GROUP}/{name} {title}", expr))
        elif doc.get("kind") == BOARD and isinstance(spec.get("json"), str):
            try:
                board = json.loads(spec["json"])
            except json.JSONDecodeError as exc:
                sys.exit(
                    refuse(f"{root.name} renders {BOARD}/{name}, whose JSON does not parse: {exc}")
                )
            for expr in walk(board):
                out.append(Expression(f"{root.name} {BOARD}/{name}", expr))
    return out


def rendered(root: dashboard_roots.Root) -> list[dict]:
    """Every object `root` renders."""
    proc = gatelib.run(
        ["kustomize", "build", str(root.path)],
        timeout=RENDER_TIMEOUT,
        what=f"kustomize build {root.name}",
    )
    if proc.returncode != 0:
        sys.exit(
            refuse(
                f"kustomize build {root.name} failed, so what it delivers could not be "
                f"read:\n{proc.stderr.strip()[:500]}"
            )
        )
    return [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]


def refuse(sentence: str) -> int:
    print(f"Cannot run: {sentence}")
    print("This gate examined nothing, which is not the same as finding nothing.")
    return gatelib.CANNOT_RUN


def main() -> int:
    gatelib.require("kustomize")
    read = [e for root in dashboard_roots.roots() for e in expressions(root, rendered(root))]
    if not read:
        return refuse(
            f"no root {dashboard_roots.relative(dashboard_roots.APPSET)} delivers renders "
            f"a PromQL expression this gate reads."
        )
    failures = [(e.where, divisor) for e in read for divisor in floored_divisors(e.expr)]
    if failures:
        print(f"✗ {len(failures)} ratio(s) divide by a rate floored with clamp_min:")
        for where, divisor in failures:
            print(f"  - {where}: divides by {divisor}")
        print(
            "\nA floor replaces the rate wherever the window holds fewer events than it, "
            "and the ratio then reads wrong. Divide by the rate filtered to positive, "
            "`(sum(rate(total[w])) > 0)`, so a window with no events reads no data."
        )
        return 1
    print(
        f"✓ no ratio divides by a rate floored with clamp_min: {len(read)} expression(s) "
        f"read across the rules and the boards whose JSON is in this tree"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
