#!/usr/bin/env python3
"""check-alert-rule-tests.py — every alert rule fires where its tests say, and nowhere else.

The other alerting gates read a rule: whether its severity routes
(check-alert-severity-routes.py), whether its summary's budget figure is the one
its expression spends (check-burn-rate-budgets.py), whether a `!= 0` guard has a
twin that fires on zero (check-alert-coverage.py). None of them runs one. A rule
whose expression never returns a series, whose threshold sits on the wrong side,
or whose `for` outlasts the outage it watches passes all three and pages nobody.
This gate runs each one.

THE POPULATION. Every rule a root of the dashboards ApplicationSet renders
(dashboard_roots), read out of `kustomize build`, so a rule a kustomization stops
listing is not tested and a rule it starts listing must be. Each must have tests
in dashboards/tests: series to load, and the times at which the rule should be
firing, and for which series.

THE ENGINE. The rule's query runs on Prometheus's own engine, over its own
loader, the pair `promtool test rules` uses (promql/promqltest's LazyLoader),
through scripts/promrules at the Prometheus version its go.mod pins. The series
are loaded in promqltest's `load` notation and held back past each evaluation's
time, as promtool holds them.

THE JUDGEMENT is Grafana's, for the one rule shape this catalog writes: an
instant Prometheus query, and a threshold expression on it that is the rule's
condition.
  - The query runs at every evaluation of the rule's group, `spec.interval`
    apart.
  - The threshold compares each series' value with its one parameter, `gt` or
    `lt`, so a NaN compares false.
  - A series fires once its condition has held at every evaluation across the
    rule's `for`. An evaluation before the first sample, which never ran, did not
    hold.
  - A query that returns no series leaves the rule Normal, as `noDataState: OK`
    says.
  - A query that fails sets the rule's state to Error, as `execErrState: Error`
    says, rather than firing it or clearing it. Every test runs queries that
    succeed, so a rule that fires or clears on a failed query does so where no
    test can say.
A test names an alert by its series' labels, `__name__` aside.

A rule of any other shape is a finding, not a skip: two queries, a reduce or math
step, a range query, another evaluator, another noDataState or another
execErrState is a rule this gate cannot say how Grafana judges, and certifying
it would be certifying a guess.
Model the shape here, with Grafana's behaviour cited, in the change that ships
it.

A rule must fire in one of its tests and stay quiet in another. One that is only
tested quiet has not been shown to fire, and one only tested firing has not been
shown to stop.

What it does not claim: that Amazon Managed Service for Prometheus answers a
query as this engine does, since it runs its own; that the series a test loads
are the ones a system exports; or that a firing alert reaches anyone, which
check-alert-severity-routes.py holds.

Exit 0 when every rule fires where its tests say and nowhere else, 1 on a
finding, 2 when it could not run: no rule rendered, no tests, a test file it
cannot read, or an evaluator that did not build or answer.
"""

from __future__ import annotations

import json
import math
import pathlib
import re
import sys
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, NoReturn

import dashboard_roots
import gatelib
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
TESTS = ROOT / "dashboards" / "tests"
PROGRAM_DIR = ROOT / "scripts" / "promrules"

RULE_GROUP = "GrafanaAlertRuleGroup"
# The datasource uid Grafana gives its server-side expressions.
EXPRESSION = "__expr__"
NO_DATA = "OK"
EXEC_ERR = "Error"
EVALUATORS = {"gt": float.__gt__, "lt": float.__lt__}

RENDER_TIMEOUT = 300
# The first build compiles Prometheus's engine and storage; later ones are cached.
BUILD_TIMEOUT = 900
CALL_TIMEOUT = 600

TEST_KEYS = frozenset({"rule", "name", "step", "series", "alerts"})
ALERT_KEYS = frozenset({"at", "firing"})

# A Prometheus duration: whole units, largest first, each at most once.
DURATION = re.compile(r"(?:(\d+)w)?(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?")
UNITS = (604800, 86400, 3600, 60, 1)

Labels = frozenset[tuple[str, str]]


def seconds(text: object) -> int | None:
    """A duration such as `1h30m` in seconds, or None when it is not one."""
    if not isinstance(text, str) or not text:
        return None
    match = DURATION.fullmatch(text)
    if not match:
        return None
    return sum(int(n) * unit for n, unit in zip(match.groups(), UNITS, strict=True) if n)


def human(total: int) -> str:
    """`total` seconds as the duration a test writes: 5400 as `1h30m`."""
    if total == 0:
        return "0s"
    out = ""
    for unit, name in zip(UNITS, "wdhms", strict=True):
        count, total = divmod(total, unit)
        out += f"{count}{name}" if count else ""
    return out


def relative(path: pathlib.Path) -> str:
    """`path` relative to the repository when it is inside it, else as given."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def refuse(sentence: str) -> NoReturn:
    print(f"Cannot run: {sentence}")
    print("This gate examined nothing, which is not the same as finding nothing.")
    sys.exit(gatelib.CANNOT_RUN)


# ── The rules ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Rule:
    """A rule as this gate runs it."""

    uid: str
    where: str
    interval: int
    hold: int
    expr: str
    evaluator: str
    threshold: float

    def holds(self, value: str) -> bool:
        """Whether a sample's value meets the threshold, as Grafana compares it."""
        return EVALUATORS[self.evaluator](float(value), self.threshold)


def shape(where: str, interval: int | None, rule: Mapping[str, Any]) -> Rule | str:
    """`rule` as this gate runs it, or the sentence saying why it cannot."""
    uid = rule.get("uid")
    if not isinstance(uid, str) or not uid:
        return f"{where} has no uid, so no test can name it"
    if not interval:
        return f"{where}: its group's spec.interval is not a duration, so when Grafana evaluates it is unknown"
    hold = seconds(rule.get("for"))
    if hold is None:
        return f"{where}: `for: {rule.get('for')!r}` is not a duration"
    if rule.get("noDataState") != NO_DATA:
        return (
            f"{where}: noDataState {rule.get('noDataState')!r}. This gate models {NO_DATA}, "
            f"under which a query with no series leaves the rule Normal"
        )
    if rule.get("execErrState") != EXEC_ERR:
        return (
            f"{where}: execErrState {rule.get('execErrState')!r}. This gate models {EXEC_ERR}, "
            f"under which a query that fails neither fires the rule nor clears it"
        )
    data = rule.get("data")
    if not isinstance(data, list) or len(data) != 2 or not all(isinstance(d, dict) for d in data):
        return (
            f"{where}: its data is {data!r}, where this gate runs one query and one threshold on it"
        )
    by_ref = {d.get("refId"): d for d in data}
    condition = by_ref.get(rule.get("condition"))
    model = (condition or {}).get("model") or {}
    if (
        condition is None
        or condition.get("datasourceUid") != EXPRESSION
        or model.get("type") != "threshold"
    ):
        return f"{where}: its condition {rule.get('condition')!r} is not a threshold expression"
    query = by_ref.get(model.get("expression"))
    if query is None or query is condition or query.get("datasourceUid") == EXPRESSION:
        return f"{where}: its threshold reads {model.get('expression')!r}, which is not a query"
    asked = query.get("model") or {}
    expr = asked.get("expr")
    if not isinstance(expr, str) or not expr.strip():
        return f"{where}: its query carries no PromQL `expr`"
    if asked.get("instant") is not True or asked.get("range"):
        return f"{where}: its query is not an instant query, and a threshold compares one value per series"
    conditions = model.get("conditions")
    if (
        not isinstance(conditions, list)
        or len(conditions) != 1
        or not isinstance(conditions[0], dict)
    ):
        return f"{where}: its threshold carries {len(conditions) if isinstance(conditions, list) else 0} conditions, where this gate reads one"
    evaluator = conditions[0].get("evaluator") or {}
    kind, params = evaluator.get("type"), evaluator.get("params")
    if kind not in EVALUATORS:
        return f"{where}: its threshold's evaluator is {kind!r}. This gate runs {' and '.join(EVALUATORS)}"
    if (
        not isinstance(params, list)
        or len(params) != 1
        or isinstance(params[0], bool)
        or not isinstance(params[0], int | float)
    ):
        return f"{where}: its {kind} evaluator's params are {params!r}, where it compares with one number"
    return Rule(uid, where, interval, hold, expr, kind, float(params[0]))


def rendered(root: dashboard_roots.Root) -> list[dict]:
    """Every rule group `root` renders."""
    proc = gatelib.run(
        ["kustomize", "build", str(root.path)],
        timeout=RENDER_TIMEOUT,
        what=f"kustomize build {root.name}",
    )
    if proc.returncode != 0:
        refuse(
            f"kustomize build {root.name} failed, so which rules it delivers could not be read:\n{proc.stderr.strip()[:500]}"
        )
    return [
        d
        for d in yaml.safe_load_all(proc.stdout)
        if isinstance(d, dict) and d.get("kind") == RULE_GROUP
    ]


def rules_of(groups: Iterable[tuple[str, dict]]) -> tuple[dict[str, Rule], set[str], list[str]]:
    """The rules `groups` hold, by uid; the uids of those it cannot run; and why."""
    rules: dict[str, Rule] = {}
    unrun: set[str] = set()
    findings: list[str] = []
    for root, group in groups:
        spec = group.get("spec") or {}
        name = (group.get("metadata") or {}).get("name", "<unnamed>")
        interval = seconds(spec.get("interval"))
        for rule in spec.get("rules") or []:
            where = f"{root}: {name}/{rule.get('title') or rule.get('uid')}"
            got = shape(where, interval, rule)
            if isinstance(got, str):
                findings.append(got)
                if isinstance(rule.get("uid"), str):
                    unrun.add(rule["uid"])
                continue
            seen = rules.get(got.uid)
            if seen is None:
                rules[got.uid] = got
            elif (seen.interval, seen.hold, seen.expr, seen.evaluator, seen.threshold) != (
                got.interval,
                got.hold,
                got.expr,
                got.evaluator,
                got.threshold,
            ):
                findings.append(
                    f"{got.where} and {seen.where} share the uid {got.uid} and differ, "
                    f"so which one a test describes is unknown"
                )
    return rules, unrun, findings


# ── The tests ──────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Alert:
    at: int
    firing: frozenset[Labels]


@dataclass(frozen=True)
class Test:
    rule: str
    name: str
    source: str
    load: str
    alerts: tuple[Alert, ...]

    @property
    def where(self) -> str:
        return f"{self.source}: {self.name}"


class Unreadable(Exception):
    """A test this gate cannot read."""


def labels_of(raw: object, where: str) -> Labels:
    if not isinstance(raw, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in raw.items()
    ):
        raise Unreadable(
            f"{where}: an alert's labels are {raw!r}, where a mapping of strings names one"
        )
    return frozenset(raw.items())


def parse_alert(raw: object, where: str) -> Alert:
    if not isinstance(raw, dict) or set(raw) != ALERT_KEYS:
        raise Unreadable(
            f"{where}: an alert is {raw!r}, where it carries exactly `at` and `firing`"
        )
    at = seconds(raw["at"])
    if at is None:
        raise Unreadable(f"{where}: `at: {raw['at']!r}` is not a duration")
    firing = raw["firing"]
    if not isinstance(firing, list):
        raise Unreadable(
            f"{where}: `firing` at {raw['at']} is {firing!r}, where it lists the alerts, or none"
        )
    return Alert(at, frozenset(labels_of(labels, where) for labels in firing))


def parse_test(raw: object, source: str, index: int) -> Test:
    """One test, or Unreadable naming what is wrong with it."""
    where = f"{source}: test {index + 1}"
    if not isinstance(raw, dict) or set(raw) != TEST_KEYS:
        keys = sorted(raw) if isinstance(raw, dict) else type(raw).__name__
        raise Unreadable(f"{where} has {keys}, where a test carries exactly {sorted(TEST_KEYS)}")
    for key in ("rule", "name"):
        if not isinstance(raw[key], str) or not raw[key].strip():
            raise Unreadable(f"{where}: `{key}` is {raw[key]!r}, where it is a string")
    step = seconds(raw["step"])
    if not step:
        raise Unreadable(f"{where}: `step: {raw['step']!r}` is not a duration longer than 0s")
    series = raw["series"]
    if (
        not isinstance(series, list)
        or not series
        or not all(isinstance(s, str) and s.strip() for s in series)
    ):
        raise Unreadable(f"{where}: `series` is {series!r}, where it lists the series to load")
    alerts = raw["alerts"]
    if not isinstance(alerts, list) or not alerts:
        raise Unreadable(
            f"{where}: `alerts` is {alerts!r}, where it lists when the rule fires, and for which series"
        )
    where = f"{source}: {raw['name']}"
    load = f"load {raw['step']}\n" + "".join(f"  {s.strip()}\n" for s in series)
    return Test(
        raw["rule"], raw["name"], source, load, tuple(parse_alert(a, where) for a in alerts)
    )


def read_tests(directory: pathlib.Path) -> list[Test]:
    """Every test under `directory`, or exit CANNOT_RUN naming each one that cannot be read."""
    if not directory.is_dir():
        refuse(f"{relative(directory)} does not exist, so no alert rule has a test to run.")
    files = sorted(directory.glob("*.yaml"))
    if not files:
        refuse(f"{relative(directory)} holds no test file.")
    tests: list[Test] = []
    problems: list[str] = []
    for path in files:
        source = relative(path)
        docs = gatelib.read_yaml_all(path)
        if (
            len(docs) != 1
            or not isinstance(docs[0], dict)
            or set(docs[0]) != {"tests"}
            or not isinstance(docs[0]["tests"], list)
        ):
            problems.append(f"{source} is not one document carrying a `tests` list")
            continue
        for index, raw in enumerate(docs[0]["tests"]):
            try:
                tests.append(parse_test(raw, source, index))
            except Unreadable as exc:
                problems.append(str(exc))
    named: dict[tuple[str, str], str] = {}
    for test in tests:
        if (test.rule, test.name) in named:
            problems.append(
                f"{test.source} and {named[test.rule, test.name]} both name a test of {test.rule} {test.name!r}"
            )
        named.setdefault((test.rule, test.name), test.source)
    if problems:
        refuse(
            "these tests cannot be read, so the rules they test were not run:\n"
            + "\n".join(f"  {p}" for p in problems)
        )
    if not tests:
        refuse(f"{relative(directory)} holds no test.")
    return tests


# ── Running them ───────────────────────────────────────────────────────────


def evaluations_at(rule: Rule, alert: Alert) -> list[int]:
    """The evaluations a firing at `alert.at` rests on: one per interval, back across the `for`."""
    back = math.ceil(rule.hold / rule.interval)
    return [alert.at - step * rule.interval for step in range(back + 1)]


def request(rules: Mapping[str, Rule], tests: Sequence[Test]) -> list[dict]:
    """The evaluations scripts/promrules runs: each test's rule, at every time its alerts rest on."""
    out = []
    for index, test in enumerate(tests):
        rule = rules[test.rule]
        times = sorted({t for alert in test.alerts for t in evaluations_at(rule, alert) if t >= 0})
        out.append({"id": str(index), "load": test.load, "expr": rule.expr, "at": times})
    return out


def build_program(dest: pathlib.Path) -> pathlib.Path:
    binary = dest / "promrules"
    proc = gatelib.run(
        ["go", "build", "-o", str(binary), "."],
        timeout=BUILD_TIMEOUT,
        what="go build of scripts/promrules",
        cwd=PROGRAM_DIR,
    )
    if proc.returncode != 0:
        refuse(f"scripts/promrules does not build:\n{proc.stderr.strip()}")
    return binary


def evaluate(binary: pathlib.Path, evaluations: list[dict]) -> dict[str, dict]:
    """The evaluator's result for each evaluation, by id, or exit CANNOT_RUN."""
    proc = gatelib.run(
        [str(binary), "evaluate"],
        timeout=CALL_TIMEOUT,
        what="promrules evaluate",
        input=json.dumps({"evaluations": evaluations}),
    )
    if proc.returncode != 0:
        refuse(f"promrules evaluate exited {proc.returncode}:\n{proc.stderr.strip()}")
    try:
        answer = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        refuse(f"promrules evaluate answered with no JSON: {exc}")
    results = answer.get("results") if isinstance(answer, dict) else None
    if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
        refuse("promrules evaluate answered no list of results")
    by_id = {r.get("id"): r for r in results}
    asked = {e["id"]: e["at"] for e in evaluations}
    if len(by_id) != len(results) or set(by_id) != set(asked):
        refuse(
            "promrules evaluate did not answer each evaluation once, so its answer cannot be matched to the tests"
        )
    for ident, result in by_id.items():
        points = result.get("points")
        if not isinstance(points, list) or (
            not result.get("error")
            and [p.get("at") if isinstance(p, dict) else None for p in points] != asked[ident]
        ):
            refuse(
                f"promrules evaluate answered evaluation {ident} at other times than it was asked"
            )
    return by_id


def show(alerts: Iterable[Labels]) -> str:
    named = sorted(
        "{" + ", ".join(f'{k}="{v}"' for k, v in sorted(labels)) + "}" for labels in alerts
    )
    return ", ".join(named) if named else "nothing"


def judge(rule: Rule, test: Test, result: Mapping[str, Any]) -> list[str]:
    """Where `rule` fired otherwise than `test` says, or failed to run."""
    where = f"{test.where} ({rule.uid})"
    if result.get("error"):
        return [f"{where}: its series did not load: {result['error']}"]
    holding: dict[int, set[Labels]] = {}
    findings = []
    for point in result.get("points") or []:
        if point.get("error"):
            findings.append(f"{where}: the query failed at {human(point['at'])}: {point['error']}")
            continue
        holding[point["at"]] = {
            frozenset((k, v) for k, v in sample["labels"].items() if k != "__name__")
            for sample in point["samples"]
            if rule.holds(sample["value"])
        }
    if findings:
        return findings
    for alert in test.alerts:
        times = evaluations_at(rule, alert)
        fired: set[Labels] = set()
        if all(t >= 0 for t in times):
            fired = set.intersection(*(holding[t] for t in times))
        if fired != set(alert.firing):
            findings.append(
                f"{where}: at {human(alert.at)} it fires for {show(fired)}, and the test says {show(alert.firing)}"
            )
    return findings


def engine() -> str:
    """The Prometheus version scripts/promrules/go.mod pins, as a reader names it."""
    found = re.search(
        r"^\s*(?:require\s+)?github\.com/prometheus/prometheus (v\S+)",
        (PROGRAM_DIR / "go.mod").read_text(),
        re.M,
    )
    return (
        f"Prometheus module {found.group(1)}" if found else "the Prometheus module its go.mod pins"
    )


def coverage(
    rules: Mapping[str, Rule], unrun: set[str], tests: Sequence[Test]
) -> tuple[dict[str, list[Test]], list[str]]:
    """Each rule's tests, and what is missing: a rule with no test, or none that
    fires or stays quiet, and a test of a rule nothing renders."""
    tested: dict[str, list[Test]] = {}
    findings: list[str] = []
    for test in tests:
        if test.rule in rules:
            tested.setdefault(test.rule, []).append(test)
        elif test.rule not in unrun:
            findings.append(f"{test.where} tests {test.rule}, which no root renders")
    for uid, rule in sorted(rules.items()):
        alerts = [a for t in tested.get(uid, []) for a in t.alerts]
        if not alerts:
            findings.append(f"{rule.where} ({uid}) has no test in {relative(TESTS)}")
            continue
        if not any(a.firing for a in alerts):
            findings.append(f"{rule.where} ({uid}) is never tested firing, so nothing shows it can")
        if all(a.firing for a in alerts):
            findings.append(
                f"{rule.where} ({uid}) is never tested quiet, so nothing shows it stops"
            )
    return tested, findings


def report(
    rules: Mapping[str, Rule], tested: Mapping[str, list[Test]], findings: Sequence[str]
) -> int:
    print(f"Alert rules run on {engine()}'s engine, judged as Grafana judges them:")
    for uid in sorted(rules):
        bad = any(f"({uid})" in f for f in findings)
        print(f"  {'FAIL' if bad else 'ok':5} {uid:44} {len(tested.get(uid, []))} test(s)")
    print()
    if findings:
        print(f"{len(findings)} finding(s):")
        for finding in findings:
            print(f"  - {finding}")
        return 1
    runs = [t for mine in tested.values() for t in mine]
    print(
        f"✓ every alert rule fires where its tests say and nowhere else: {len(rules)} rule(s), "
        f"{len(runs)} test(s), {sum(len(t.alerts) for t in runs)} expectation(s)"
    )
    print(
        "  whether Amazon Managed Service for Prometheus answers each query as this engine does, "
        "and whether a firing alert reaches anyone, are outside this claim"
    )
    return 0


def main() -> int:
    gatelib.require("kustomize", "go")
    groups = [(root.name, group) for root in dashboard_roots.roots() for group in rendered(root)]
    rules, unrun, findings = rules_of(groups)
    if not rules and not unrun:
        refuse(
            f"no root {dashboard_roots.relative(dashboard_roots.APPSET)} delivers renders an alert rule."
        )
    tested, missing = coverage(rules, unrun, read_tests(TESTS))
    findings.extend(missing)
    runnable = [t for mine in tested.values() for t in mine]
    with tempfile.TemporaryDirectory() as tmp:
        results = evaluate(build_program(pathlib.Path(tmp)), request(rules, runnable))
    for index, test in enumerate(runnable):
        findings.extend(judge(rules[test.rule], test, results[str(index)]))
    return report(rules, tested, findings)


if __name__ == "__main__":
    sys.exit(main())
