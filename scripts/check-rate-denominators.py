#!/usr/bin/env python3
"""No ratio in a rule or on a board divides by a rate floored with clamp_min or
filtered above zero, and no tile goes on showing a ratio whose window has emptied.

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

A filter above zero is the floor written another way. With `> 0.05`, a window with
fewer than three events a minute has no ratio, so its rule stays silent there with
every event failing, and the rule still passes its tests at real traffic.

A tile is where a ratio with no value misleads. It shows one value, and queried
over the board's time range it shows the last one there was. The one-hour burn of
an operator that has stopped would stay a green 0.0 for hours. Queried for the
instant, the tile reads no data.

WHAT IT CHECKS

Every PromQL expression a root renders, read out of `kustomize build` of each
root applicationsets/dashboards.yaml delivers (dashboard_roots): each alert
rule's query, and each query on a board whose JSON is in this tree. A board
imported by its grafana.com id is not, so it is not read. A division is a
finding when its divisor holds, at any depth, a `clamp_min` or a `clamp` whose
first argument calls `rate`, `irate` or `increase`. At any depth, because
scaling, summing or filtering a floored rate keeps the floor:
`(clamp_min(sum(rate(total[w])), 0.001) > 0)` is positive for a window with no
event in it. `increase` counts as `rate` does: a count floored at one event still
gives an empty window a ratio. A `>` or a `<` in a divisor that calls one of the
three is a finding too, unless it reads `> 0`. A least amount of traffic that a
rule is to wait for stands beside the ratio, as a condition of its own.

A tile, a panel that shows one value, is a finding when it divides by events as
above, floored or not, and its query does not set `instant`, or sets `range` as
well.

A floor under anything else, such as a budget or a gauge's average over a window,
floors no event rate, and a `clamp_min` that is not in a divisor, such as a
remaining budget floored at zero, divides nothing. A constant added to the rate,
or put in its place by `or vector(...)`, changes a quiet window's ratio too, and
this does not look for one.

Expressions are tokenized, not matched: a quoted label value or a comment cannot
open or close a parenthesis, and a divisor is found by its brackets, not by its
spelling.

A tree whose roots render no expression at all stops the gate with CANNOT_RUN:
a gate that read nothing has not passed.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterator, Mapping, Sequence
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
# word, a bracket, or any other single character. A comment is white space.
TOKEN = re.compile(
    r"""(?P<string>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`[^`]*`)"""
    r"""|(?P<word>[A-Za-z_:][A-Za-z0-9_:]*)"""
    r"""|(?P<space>\s+|\#[^\n]*)"""
    r"""|(?P<other>.)""",
    re.S,
)
OPENS = {"(": ")", "[": "]", "{": "}"}
# What PromQL lets stand between a division and its divisor. It reads these words
# in either case, and a function's name in lower case alone.
MATCHING = ("on", "ignoring", "group_left", "group_right")
# What ends a divisor, outside its own brackets, as a token's kind and text. A
# power binds tighter than a division, so `^` does not.
ENDS = frozenset(("other", mark) for mark in "*/%+-=!<>,)]}") | frozenset(
    ("word", word) for word in ("and", "or", "unless", "atan2")
)
# The functions that raise their first argument to a minimum, and those that turn
# a counter into the events of a window.
FLOORS = ("clamp_min", "clamp")
EVENTS = ("rate", "irate", "increase")
# The panels that show one value.
TILES = ("stat", "gauge", "bargauge")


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
    # Whether a tile shows it from a query over the board's time range.
    ranged_tile: bool = False


def tokens(expr: str) -> list[Token]:
    """`expr` as tokens, white space and comments dropped."""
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


def divisor(toks: Sequence[Token], i: int) -> range:
    """Where the divisor after a division at `i - 1` sits among `toks`.

    Past any vector matching and sign, up to the first operator outside its own
    brackets.
    """
    while i < len(toks) and toks[i].kind == "word" and toks[i].text.lower() in MATCHING:
        i += 1
        if i < len(toks) and toks[i].text == "(":
            i = closing(toks, i) + 1
    while i < len(toks) and toks[i].text in ("+", "-"):
        i += 1
    start = i
    while i < len(toks):
        kind, text = toks[i].kind, toks[i].text.lower()
        if (kind, text) in ENDS:
            break
        if kind == "other" and text in OPENS:
            i = closing(toks, i)
        i += 1
    return range(start, min(i, len(toks)))


def calls(toks: Sequence[Token], i: int, functions: Sequence[str]) -> bool:
    """Whether the token at `i` calls one of `functions`."""
    if toks[i].kind != "word" or toks[i].text not in functions:
        return False
    return i + 1 < len(toks) and toks[i + 1].text == "("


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


def divisors(toks: Sequence[Token]) -> Iterator[range]:
    """Where the divisor of each division among `toks` sits."""
    for i, tok in enumerate(toks):
        if tok.kind == "other" and tok.text == "/":
            yield divisor(toks, i + 1)


def divides_by_events(expr: str) -> bool:
    """Whether a division in `expr` is by the events of a window."""
    toks = tokens(expr)
    return any(calls(toks, j, EVENTS) for span in divisors(toks) for j in span)


def floored_divisors(expr: str) -> list[str]:
    """Each floor under an event rate in a divisor of `expr`, as written."""
    toks = tokens(expr)
    # By where each starts: a floor inside two divisors is one floor.
    found = {}
    for span in divisors(toks):
        for j in span:
            if not calls(toks, j, FLOORS):
                continue
            close = closing(toks, j + 1)
            floored = first_argument(toks[j + 2 : close])
            if any(calls(floored, k, EVENTS) for k in range(len(floored))):
                found[j] = expr[toks[j].start : toks[min(close, len(toks) - 1)].end]
    return [found[j] for j in sorted(found)]


def filtered_divisors(expr: str) -> list[str]:
    """Each comparison but `> 0` in a divisor of `expr` by the events of a window, as written."""
    toks = tokens(expr)
    # By where each starts: a filter inside two divisors is one filter.
    found = {}
    for span in divisors(toks):
        if not any(calls(toks, j, EVENTS) for j in span):
            continue
        for j in span:
            if toks[j].kind != "other" or toks[j].text not in (">", "<"):
                continue
            # What it compares with sits as a divisor does, after its operator: one
            # character, or two with an equals sign.
            single = "=" not in [t.text for t in toks[j + 1 : j + 2]]
            against = divisor(toks, j + 1 if single else j + 2)
            if toks[j].text == ">" and single and [toks[k].text for k in against] == ["0"]:
                continue
            found[j] = expr[toks[j].start : toks[against.stop - 1].end]
    return [found[j] for j in sorted(found)]


def walk(node: Any, panel: Mapping[str, Any]) -> Iterator[tuple[dict, Mapping[str, Any]]]:
    """Every query with an `expr` under `node`, a board's JSON or part of it, and
    the panel it is on: the innermost to hold targets, or else `panel`."""
    if isinstance(node, dict):
        if "targets" in node:
            panel = node
        if isinstance(node.get("expr"), str):
            yield node, panel
        for value in node.values():
            yield from walk(value, panel)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value, panel)


def ranged_tile(query: Mapping[str, Any], panel: Mapping[str, Any]) -> bool:
    """Whether `panel` is a tile and Grafana runs `query` over the board's time
    range: it does unless the query sets `instant`, and also when it sets both."""
    return panel.get("type") in TILES and bool(query.get("range") or not query.get("instant"))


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
            for query, panel in walk(board, {}):
                where = f"{root.name} {BOARD}/{name} {panel.get('title', '')}".rstrip()
                out.append(Expression(where, query["expr"], ranged_tile(query, panel)))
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
    floored = [(e.where, floor) for e in read for floor in floored_divisors(e.expr)]
    if floored:
        print(f"✗ {len(floored)} ratio(s) divide by a rate floored with clamp_min:")
        for where, floor in floored:
            print(f"  - {where}: divides by {floor}")
        print(
            "\nA floor replaces the rate wherever the window holds fewer events than it, "
            "and the ratio then reads wrong. Divide by the rate filtered to positive, "
            "`(sum(rate(total[w])) > 0)`, so a window with no events reads no data."
        )
    filtered = [(e.where, cut) for e in read for cut in filtered_divisors(e.expr)]
    if filtered:
        print(f"✗ {len(filtered)} ratio(s) divide by a rate filtered by more than `> 0`:")
        for where, cut in filtered:
            print(f"  - {where}: divides by the rate where it is {cut}")
        print(
            "\nA window with fewer events than that has no ratio, so a rule stays silent in "
            "it whatever share of them fail. Filter the divisor with `> 0` alone, and put "
            "the least traffic a rule is to wait for beside the ratio."
        )
    stale = [e.where for e in read if e.ranged_tile and divides_by_events(e.expr)]
    if stale:
        print(f"✗ {len(stale)} tile(s) query a ratio of events over the board's time range:")
        for where in stale:
            print(f"  - {where}")
        print(
            "\nOnce its window holds no events the ratio has no value, and the tile goes on "
            'showing the last one it had. Set `"instant": true` on the query, and no `range`.'
        )
    if floored or filtered or stale:
        return 1
    print(
        f"✓ no ratio divides by a rate floored with clamp_min or filtered above zero, and "
        f"each tile showing a ratio of events queries for the instant: {len(read)} "
        f"expression(s) read across the rules and the boards whose JSON is in this tree"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
