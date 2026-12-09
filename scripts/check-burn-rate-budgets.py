#!/usr/bin/env python3
"""The budget a burn-rate alert claims is the one its own expression spends.

WHY THIS EXISTS

A multi-window burn-rate rule fires on a rate of spend, and its summary is the
alert TITLE — the sentence that reaches a human first and often the only one
they read. One ticket-tier rule said:

    summary: operator reconcile latency budget burning (100% over 3d)

for an expression comparing against a burn factor of 1 over a 3d window. Factor
1 spends the budget at exactly the rate that exhausts it over the SLO window, so
three days of it consumes three days' worth: 10% of a 30d budget, not 100%. The
title described total exhaustion — the most urgent condition an SLO has — on the
least urgent tier the file ships.

Both readings of that title are damaging. Escalated, it is an outage that is not
happening. Recognised as wrong, it teaches on-call that these titles are not to
be trusted, which spends the credibility of the three tiers that are right.

Nothing could see it. The expression is correct; only the sentence describing it
is wrong, so every rule-level validation passes. kubeconform SKIPs the
grafana.integreatly.org CRDs, running the rule (check-alert-rule-tests.py) says
when it fires and nothing about its title, and a summary is free-text that
nothing parses.

WHAT IT CHECKS

The claim is checked against arithmetic, not against a table of expected
figures. For a burn rule with factor `f` over long window `w`, against an SLO
window `W`:

    budget consumed = f * w / W

Every term comes from the tree:

  * `f` and `w` from the rule's own expression — the `> bool f` threshold and
    the longest range selector in it;
  * `W` from the dashboard panel measuring the same metric selector over its
    longest explicit range — read out of the RENDER, not off disk, so it is the
    panel a cluster receives. That is the panel displaying the objective this
    rule burns against, in a different file, edited by different work.

The figure therefore has no independent existence. There is no number here to
correct, and none in the summary that anything trusts: the sentence is checked
against the arithmetic that produces it, every term of which is read from a
place that would have to be edited in step for a wrong figure to survive.

So there is no constant here to agree with the standard today and be compared to
nothing tomorrow. A figure that drifts fails against the expression that
produces it; an SLO window that moves fails against the panel that measures it;
and a panel that stops being delivered stops anchoring anything, which is a
finding rather than a silent fallback to whatever the summary says.

Every rule whose expression is a burn-rate expression must carry the claim. A
burn-rate title that does not say how much budget is at stake tells the reader
nothing they can act on, and leaving the claim out would otherwise remove the
rule from this gate's corpus without removing the rule.

WHAT IT DOES NOT CHECK

  * Whether the SLO objective is the right one. `W` is read from the panel that
    measures it; that the business wants 30d rather than 28d is not a fact in
    this repository.
  * Whether the factors implement the alerting policy correctly. That 14.4 over
    1h is the intended fast tier is a design decision; this asserts only that
    the sentence and the expression describe the same spend.
  * Whether the rule fires. The expression is read here, and
    check-alert-rule-tests.py runs it.
  * The `description` under each summary, which states the same thing in prose
    and in a different shape per file. The summary is checked because it is the
    title — the sentence that reaches a human whether or not they open the rule.
  * Agreement with the org SLO standard. The standard is the authority for these
    figures and it is not in this repository, so what is asserted here is that
    the catalog agrees with ITSELF: the sentence, the expression, and the panel
    measuring the objective all describe one spend. A window that moved in the
    standard and nowhere else would leave this green.

WHERE THE RULES AND PANELS COME FROM

Every root applicationsets/dashboards.yaml delivers (dashboard_roots). A rule is
read out of its root's alerting directory, and its objective out of the panels
delivered with it: the panels of every root that reaches every cluster the
rule's root does. A system's rules can sit in a root that lands on some
clusters only while its panels sit in dashboards/base, which lands on all of
them, and that rule still has its panel wherever it fires. A panel in a root
that lands on fewer clusters than the rule does is not its objective, because
on some cluster the rule fires and the panel does not exist.
"""

from __future__ import annotations

import json
import pathlib
import re
import sys
from collections.abc import Mapping, Sequence
from fractions import Fraction

import dashboard_roots
import gatelib
import yaml

_here = pathlib.Path(__file__).resolve().parent

ROOT = _here.parent
# The bound on the kustomize build this gate reads its corpus from. A build that
# runs it out produced nothing to read, so it is CANNOT_RUN (gatelib.run).
RENDER_TIMEOUT = 300
RULE_GROUP = "GrafanaAlertRuleGroup"
DASHBOARD = "GrafanaDashboard"

UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}

# `metric{labels}[range]` — the labels are kept because they are part of what a
# panel has to match to be measuring the same thing.
SELECTOR = re.compile(r"(?P<sel>[a-zA-Z_:][a-zA-Z0-9_:]*(?:\{[^}]*\})?)\[(?P<range>\d+[smhdw])\]")
# The burn factor, and what separates it from every other `> bool` in a rule.
# A burn comparison is made against the error ratio NORMALISED by the budget:
# `<error ratio> / <budget> > bool <factor>`. Matching `> bool` alone also
# matches the traffic guard these rules carry — `sum(rate(...)) > bool 0.0167`,
# roughly one request a minute, there to stop an idle service alerting on a
# ratio computed from nothing. Read as a factor it makes a rule look like two
# contradictory claims about one rate of spend.
FACTOR = re.compile(r"/\s*(?P<budget>0\.\d+)\s*>\s*bool\s+(?P<factor>\d+(?:\.\d+)?)")
# The claim in the summary: a percentage of budget over a window.
CLAIM = re.compile(r"(?P<pct>\d+(?:\.(?P<frac>\d+))?)%\s+(?:in|over)\s+(?P<window>\d+[smhdw])")


def under_root(path: pathlib.Path) -> str:
    """`path` relative to the repository when it is inside it, else as given."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def seconds(duration: str) -> int:
    """A PromQL duration in seconds. The grammar here is a single unit, which
    is what every range in this catalog uses; a compound `1h30m` would not match
    SELECTOR and so would never reach this."""
    return int(duration[:-1]) * UNIT_SECONDS[duration[-1]]


def human(total: int) -> str:
    """Seconds as the largest whole unit that divides them, for messages that a
    reader compares against a duration written in the file."""
    for unit in ("w", "d", "h", "m"):
        size = UNIT_SECONDS[unit]
        if total >= size and total % size == 0:
            return f"{total // size}{unit}"
    return f"{total}s"


def rule_expr(rule: dict) -> str:
    """The rule's query, as one string.

    A Grafana rule carries a list of `data` stages; the burn arithmetic is in
    the datasource query, and the later stages are threshold expressions over
    its result.
    """
    for stage in rule.get("data") or []:
        if not isinstance(stage, dict):
            continue
        expr = (stage.get("model") or {}).get("expr")
        if isinstance(expr, str) and expr.strip():
            return expr
    return ""


def burn_rules(alert_dir: pathlib.Path):
    """(path, group, rule, expr) for every rule whose query is a burn-rate one.

    Selected on the EXPRESSION rather than on the summary. Selecting on the
    sentence would let a rule leave this gate's corpus by having its claim
    deleted, which is the one edit most likely to accompany a wrong figure.
    """
    for path in sorted(alert_dir.glob("*.yaml")):
        for doc in gatelib.read_yaml_all(path):
            if not isinstance(doc, dict) or doc.get("kind") != RULE_GROUP:
                continue
            group = (doc.get("metadata") or {}).get("name", path.stem)
            for rule in (doc.get("spec") or {}).get("rules") or []:
                if not isinstance(rule, dict):
                    continue
                expr = rule_expr(rule)
                if FACTOR.search(expr) and SELECTOR.search(expr):
                    yield path, str(group), rule, expr


def long_window(expr: str) -> tuple[int, set[str]]:
    """The longest range in `expr`, and the selectors carrying it.

    A dual-window burn rule ANDs a long window against a short confirmation
    window. The long one is the period the claim is about; the short one exists
    to stop the alert firing on a spike that has already stopped.
    """
    ranges: dict[int, set[str]] = {}
    for m in SELECTOR.finditer(expr):
        ranges.setdefault(seconds(m.group("range")), set()).add(re.sub(r"\s+", "", m.group("sel")))
    longest = max(ranges)
    return longest, ranges[longest]


def factors(expr: str) -> set[Fraction]:
    """Every burn factor the expression compares against.

    A set, because a dual-window rule states the same factor twice and a rule
    stating two different ones is not a single claim about a rate of spend.
    """
    return {Fraction(m.group("factor")) for m in FACTOR.finditer(expr)}


def delivered_dashboards(root: pathlib.Path) -> list[dict]:
    """The dashboard JSON of every GrafanaDashboard `root` renders.

    Read from the render rather than off disk, because `resources` is an
    explicit list and a panel can stop being delivered without moving, being
    edited, or failing to render. A dashboard the catalog no longer ships is
    not a second source: the rules would keep burning against an objective
    nobody can see, and this gate would keep certifying their figures against
    a document no cluster receives.
    """
    gatelib.require("kustomize")
    proc = gatelib.run(
        ["kustomize", "build", str(root)],
        timeout=RENDER_TIMEOUT,
        what=f"kustomize build {under_root(root)}",
    )
    if proc.returncode != 0:
        print(
            f"Cannot run: kustomize build {under_root(root)} failed, so "
            f"which panels this catalog delivers could not be read. The "
            f"dashboards on disk say nothing about that on their own."
        )
        print(proc.stderr.strip()[:500])
        sys.exit(gatelib.CANNOT_RUN)
    out: list[dict] = []
    for doc in yaml.safe_load_all(proc.stdout):
        if not isinstance(doc, dict) or doc.get("kind") != DASHBOARD:
            continue
        raw = (doc.get("spec") or {}).get("json")
        if not isinstance(raw, str):
            continue
        try:
            out.append(json.loads(raw))
        except json.JSONDecodeError as err:
            # Refusing to skip a dashboard that will not parse. A gate that
            # silently drops its subject reports success over nothing.
            name = (doc.get("metadata") or {}).get("name", "<unnamed>")
            print(
                f"Cannot run: {DASHBOARD}/{name} renders spec.json that is not "
                f"valid JSON, so the objective it measures could not be read: "
                f"{err}"
            )
            sys.exit(gatelib.CANNOT_RUN)
    return out


def panel_windows(root: pathlib.Path) -> dict[str, int]:
    """selector -> the longest explicit range a panel `root` delivers applies to it.

    The SLO window, read from the panel that displays the objective. A burn
    window is by construction shorter than the window it burns against, so the
    longest range a panel measures this selector over is the objective's.
    """
    out: dict[str, int] = {}
    for dash in delivered_dashboards(root):
        for expr in panel_exprs(dash):
            for m in SELECTOR.finditer(expr):
                sel = re.sub(r"\s+", "", m.group("sel"))
                out[sel] = max(out.get(sel, 0), seconds(m.group("range")))
    return out


def objective_windows(
    rule_root: dashboard_roots.Root,
    every: Sequence[dashboard_roots.Root],
    panels: Mapping[pathlib.Path, Mapping[str, int]],
) -> dict[str, int]:
    """selector -> the longest range a panel delivered WITH `rule_root`'s rules
    applies to it: a panel of any root that reaches every cluster `rule_root`
    lands on. `panels` is each root's panel_windows, rendered once."""
    out: dict[str, int] = {}
    for root in every:
        if root.reaches_wherever(rule_root):
            for sel, window in panels[root.path].items():
                out[sel] = max(out.get(sel, 0), window)
    return out


def panel_exprs(node) -> list[str]:
    """Every `expr` under a dashboard, rows and nested panels included."""
    found: list[str] = []
    if isinstance(node, dict):
        expr = node.get("expr")
        if isinstance(expr, str) and expr.strip():
            found.append(expr)
        for value in node.values():
            found.extend(panel_exprs(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(panel_exprs(item))
    return found


def decimal(value: Fraction) -> str:
    """A Fraction as the decimal a reader will find in the expression.

    Exact arithmetic is what lets the comparison be an equality rather than a
    tolerance, but `72/5` is not the string anyone can search the file for. A
    factor is read from decimal text, so its denominator divides a power of ten
    and every digit can be written out; a float would round it to six. A value
    no decimal writes exactly is written as the fraction it is.
    """
    if value.denominator == 1:
        return str(value.numerator)
    rest, twos, fives = value.denominator, 0, 0
    while rest % 2 == 0:
        rest, twos = rest // 2, twos + 1
    while rest % 5 == 0:
        rest, fives = rest // 5, fives + 1
    if rest != 1:
        return f"{value.numerator}/{value.denominator}"
    places = max(twos, fives)
    sign = "-" if value < 0 else ""
    digits = str(abs(value.numerator) * 10**places // value.denominator).rjust(places + 1, "0")
    return f"{sign}{digits[:-places]}.{digits[-places:]}"


def as_percent(value: Fraction, places: int) -> str:
    """`value` as a percentage string with `places` decimals.

    Rounded half to even, as round() rounds a Fraction, and written from
    integers alone: a float would misplace the last digits of a large figure.
    """
    units = round(value * 100 * 10**places)
    if places == 0:
        return str(units)
    whole, rest = divmod(abs(units), 10**places)
    return f"{'-' if units < 0 else ''}{whole}.{rest:0{places}d}"


def main() -> int:
    every = dashboard_roots.roots()
    holding = [r for r in every if r.alerting.is_dir()]
    if not holding:
        print(
            f"Cannot run: no root {dashboard_roots.relative(dashboard_roots.APPSET)} "
            f"delivers keeps an alerting directory, so the burn-rate rules whose "
            f"claims this gate checks are not there."
        )
        print("This gate examined nothing, which is not the same as finding nothing.")
        return gatelib.CANNOT_RUN

    rules = [(root, *found) for root in holding for found in burn_rules(root.alerting)]
    if not rules:
        print(
            f"Cannot run: no burn-rate rule found under "
            f"{', '.join(under_root(r.alerting) for r in holding)}. A run over no rule "
            f"reports what a catalog of correct claims reports."
        )
        return gatelib.CANNOT_RUN

    panels = {root.path: panel_windows(root.path) for root in every}
    windows_of = {root: objective_windows(root, every, panels) for root in holding}
    failures: list[str] = []
    checked = 0

    for rule_root, path, group, rule, expr in rules:
        windows = windows_of[rule_root]
        title = str(rule.get("title") or rule.get("uid") or "<unnamed>")
        where = f"{path.name}: {group}/{title}"

        seen = factors(expr)
        if len(seen) != 1:
            failures.append(
                f"{where} compares against {len(seen)} different burn factors "
                f"({', '.join(decimal(f) for f in sorted(seen))}), so there is no one "
                f"rate of spend for its summary to be describing."
            )
            continue
        factor = seen.pop()

        window, selectors = long_window(expr)

        summary = str((rule.get("annotations") or {}).get("summary") or "")
        claim = CLAIM.search(summary)
        if not claim:
            failures.append(
                f"{where} is a burn-rate rule and its summary states no budget "
                f"figure: {summary!r}. The summary is the alert title, and a burn "
                f"title that does not say how much budget is at stake gives the "
                f"reader nothing to act on."
            )
            continue

        stated_window = seconds(claim.group("window"))
        if stated_window != window:
            failures.append(
                f"{where} says {claim.group(0)!r} and its expression measures over "
                f"{human(window)}. The sentence and the query describe different "
                f"periods, so one of them is about an alert that does not exist."
            )
            continue

        objective = {windows[sel] for sel in selectors if sel in windows}
        if not objective:
            failures.append(
                f"{where} claims {claim.group(0)!r} and no dashboard delivered "
                f"wherever {rule_root.name} lands measures "
                f"{' or '.join(sorted(selectors))} over an explicit range. The "
                f"figure is compared to nothing, which is how the last wrong one "
                f"survived."
            )
            continue
        if len(objective) > 1:
            failures.append(
                f"{where} burns against selectors whose panels measure them over "
                f"{', '.join(human(w) for w in sorted(objective))}. Which of those "
                f"is the SLO window decides the figure, and the tree states both."
            )
            continue
        slo = objective.pop()

        places = len(claim.group("frac") or "")
        derived = factor * Fraction(window, slo)
        stated = Fraction(claim.group("pct")) / 100
        if as_percent(derived, places) != as_percent(stated, places):
            failures.append(
                f"{where} claims {claim.group(0)!r} and its expression spends "
                f"{as_percent(derived, places)}% over {human(window)}: burn factor "
                f"{decimal(factor)} against a {human(slo)} objective is "
                f"{decimal(factor)} x {human(window)} / {human(slo)}. This "
                f"sentence is the alert title."
            )
            continue
        checked += 1

    if failures:
        print(f"{len(failures)} burn-rate budget claim(s) the expression does not support:\n")
        for f in failures:
            print(f"  {f}")
        return 1

    objectives = sorted(
        {
            human(windows_of[r][sel])
            for r, _p, _g, _r, e in rules
            for sel in long_window(e)[1]
            if sel in windows_of[r]
        }
    )
    print(
        f"✓ every burn-rate summary states the budget its expression spends: "
        f"{checked} rule(s) across {len({g for _r, _p, g, _rule, _e in rules})} group(s), "
        f"each derived from its own factor and window against the "
        f"{', '.join(objectives)} objective(s) the dashboards measure"
    )
    print(
        "  the objective itself, the choice of factors, and whether any rule "
        "fires are outside this claim"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
