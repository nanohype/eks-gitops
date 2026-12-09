"""Unit tests for the alert-rule test gate.

The gate's own failure mode is a FALSE PASS: a rule certified as firing where
its tests say when the comparison did not do what Grafana does with the rule.
That happens three ways, and these concentrate on them. A rule of a shape the
gate does not model is read as if it were one it does. An evaluation the `for`
rests on is skipped or counted twice. Or an answer from the evaluator is
matched to the wrong test.

scripts/promrules carries its own tests of the engine. Here its answers are
written by hand, so each verdict is a fact about the gate alone, and the suite
runs where Go is not installed.
"""

from __future__ import annotations

import contextlib
import copy
import io
import json
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import yaml
from gateloader import load

gate = load("check-alert-rule-tests")
roots = load("dashboard_roots")


def rule(**changes):
    """The one shape every rule here has, with `changes` applied on top."""
    out = {
        "uid": "r",
        "title": "R",
        "for": "5m",
        "noDataState": "OK",
        "execErrState": "Error",
        "condition": "B",
        "data": [
            {
                "refId": "A",
                "datasourceUid": "managed-prometheus",
                "model": {"expr": "up == 0", "instant": True, "range": False},
            },
            {
                "refId": "B",
                "datasourceUid": "__expr__",
                "model": {
                    "type": "threshold",
                    "expression": "A",
                    "conditions": [{"evaluator": {"type": "gt", "params": [0]}}],
                },
            },
        ],
    }
    out.update(changes)
    return out


def query(model_changes=None, **changes):
    data = copy.deepcopy(rule()["data"])
    data[0]["model"].update(model_changes or {})
    data[0].update(changes)
    return rule(data=data)


def threshold(model_changes=None, **changes):
    data = copy.deepcopy(rule()["data"])
    data[1]["model"].update(model_changes or {})
    data[1].update(changes)
    return rule(data=data)


def made(**changes):
    """A Rule as the gate reads it."""
    fields = {
        "uid": "r",
        "where": "dashboards/base: g/R",
        "interval": 60,
        "hold": 0,
        "expr": "up == 0",
        "evaluator": "gt",
        "threshold": 0.0,
    }
    fields.update(changes)
    return gate.Rule(**fields)


def labels(**pairs):
    return frozenset(pairs.items())


def a_test(rule_uid="r", alerts=((60, ()),), name="t"):
    return gate.Test(
        rule_uid,
        name,
        "dashboards/tests/x.yaml",
        "load 1m\n  up 0\n",
        tuple(gate.Alert(at, frozenset(firing)) for at, firing in alerts),
    )


def point(at, *samples, error=None):
    out = {
        "at": at,
        "samples": [{"labels": dict(ls), "value": value} for ls, value in samples],
    }
    if error:
        out["error"] = error
    return out


def refused(fn, *args):
    """What `fn` printed when it exited CANNOT_RUN; fails the test otherwise."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        try:
            fn(*args)
        except SystemExit as exc:
            if exc.code != gate.gatelib.CANNOT_RUN:
                raise AssertionError(f"exit {exc.code}, not CANNOT_RUN") from exc
            return out.getvalue()
    raise AssertionError("it returned instead of refusing")


def done(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess([], returncode, stdout, stderr)


class Durations(unittest.TestCase):
    def test_a_duration_reads_as_seconds(self):
        for text, want in {"1h30m": 5400, "0s": 0, "2w1d": 1296000, "45s": 45, "1d": 86400}.items():
            self.assertEqual(gate.seconds(text), want, text)

    def test_anything_else_is_no_duration(self):
        for text in ("", None, 5, "5", "1m1h", "1.5m", "5 m", "1y"):
            self.assertIsNone(gate.seconds(text), text)

    def test_a_count_of_seconds_is_written_as_a_test_writes_it(self):
        for total, want in {
            0: "0s",
            5400: "1h30m",
            90061: "1d1h1m1s",
            604800: "1w",
            59: "59s",
        }.items():
            self.assertEqual(gate.human(total), want)

    def test_a_path_is_named_from_the_repository_where_it_can_be(self):
        self.assertEqual(gate.relative(gate.TESTS / "a.yaml"), "dashboards/tests/a.yaml")
        self.assertEqual(gate.relative(pathlib.Path("/elsewhere/a.yaml")), "/elsewhere/a.yaml")


class TheShapeItRuns(unittest.TestCase):
    def shape(self, raw, interval=60):
        return gate.shape("w", interval, raw)

    def test_the_modelled_shape_is_read_whole(self):
        self.assertEqual(
            self.shape(rule()),
            gate.Rule("r", "w", 60, 300, "up == 0", "gt", 0.0),
        )

    def test_lt_is_read_too(self):
        got = self.shape(
            threshold({"conditions": [{"evaluator": {"type": "lt", "params": [1.5]}}]})
        )
        self.assertEqual((got.evaluator, got.threshold), ("lt", 1.5))

    def assertNotRun(self, raw, says, interval=60):
        got = self.shape(raw, interval)
        self.assertIsInstance(got, str, got)
        self.assertIn(says, got)

    def test_a_rule_no_test_can_name(self):
        for uid in (None, "", 7):
            self.assertNotRun(rule(uid=uid), "has no uid")

    def test_a_group_with_no_interval(self):
        for interval in (None, 0):
            self.assertNotRun(rule(), "spec.interval is not a duration", interval)

    def test_a_for_that_is_no_duration(self):
        raw = rule()
        del raw["for"]
        self.assertNotRun(raw, "`for: None` is not a duration")
        self.assertNotRun(rule(**{"for": "5"}), "`for: '5'`")

    def test_any_other_no_data_state(self):
        self.assertNotRun(rule(noDataState="NoData"), "noDataState 'NoData'")

    def test_any_other_exec_err_state(self):
        for state in ("Alerting", "OK", "KeepLast"):
            self.assertNotRun(rule(execErrState=state), f"execErrState {state!r}")
        raw = rule()
        del raw["execErrState"]
        self.assertNotRun(raw, "execErrState None")

    def test_data_that_is_not_one_query_and_one_threshold(self):
        two = rule()["data"]
        for data in (None, two[:1], [*two, two[0]], [two[0], "B"]):
            self.assertNotRun(rule(data=data), "where this gate runs one query and one threshold")

    def test_a_condition_that_is_not_a_threshold(self):
        self.assertNotRun(rule(condition="C"), "its condition 'C' is not a threshold expression")
        self.assertNotRun(
            threshold(datasourceUid="managed-prometheus"), "is not a threshold expression"
        )
        self.assertNotRun(threshold({"type": "reduce"}), "is not a threshold expression")
        self.assertNotRun(threshold(model=None), "is not a threshold expression")

    def test_a_threshold_on_something_other_than_a_query(self):
        self.assertNotRun(
            threshold({"expression": "Z"}), "its threshold reads 'Z', which is not a query"
        )
        self.assertNotRun(threshold({"expression": "B"}), "its threshold reads 'B'")
        self.assertNotRun(query(datasourceUid="__expr__"), "its threshold reads 'A'")

    def test_a_query_with_no_promql(self):
        self.assertNotRun(query({"expr": "  "}), "carries no PromQL")
        self.assertNotRun(query({"expr": None}), "carries no PromQL")
        self.assertNotRun(query(model=None), "carries no PromQL")

    def test_a_range_query(self):
        self.assertNotRun(query({"instant": False}), "is not an instant query")
        self.assertNotRun(query({"range": True}), "is not an instant query")

    def test_conditions_that_are_not_one(self):
        self.assertNotRun(threshold({"conditions": None}), "carries 0 conditions")
        cond = {"evaluator": {"type": "gt", "params": [0]}}
        self.assertNotRun(threshold({"conditions": [cond, cond]}), "carries 2 conditions")
        self.assertNotRun(threshold({"conditions": ["gt"]}), "carries 1 conditions")

    def test_an_evaluator_it_does_not_run(self):
        self.assertNotRun(
            threshold({"conditions": [{"evaluator": {"type": "within_range", "params": [0, 1]}}]}),
            "evaluator is 'within_range'. This gate runs gt and lt",
        )
        self.assertNotRun(threshold({"conditions": [{}]}), "evaluator is None")

    def test_params_that_are_not_one_number(self):
        for params in (None, [], [0, 1], [True], ["0"]):
            self.assertNotRun(
                threshold({"conditions": [{"evaluator": {"type": "gt", "params": params}}]}),
                "where it compares with one number",
            )

    def test_a_value_holds_as_grafana_compares_it(self):
        over = made(threshold=1.0)
        self.assertTrue(over.holds("1.5"))
        self.assertFalse(over.holds("1"))
        self.assertTrue(over.holds("+Inf"))
        self.assertFalse(over.holds("NaN"))
        under = made(evaluator="lt", threshold=1.0)
        self.assertTrue(under.holds("0.5"))
        self.assertFalse(under.holds("NaN"))


class TheRulesRendered(unittest.TestCase):
    root = roots.Root(roots.ROOT / "dashboards" / "base")

    def test_the_rule_groups_a_root_renders_are_read(self):
        group = {"kind": "GrafanaAlertRuleGroup", "metadata": {"name": "g"}}
        rendered = yaml.safe_dump_all([group, {"kind": "GrafanaFolder"}, ["a list"], group])
        with mock.patch.object(gate.gatelib, "run", return_value=done(stdout=rendered)) as run:
            self.assertEqual(gate.rendered(self.root), [group, group])
        self.assertEqual(run.call_args.args[0], ["kustomize", "build", str(self.root.path)])

    def test_a_root_that_does_not_render_cannot_be_read(self):
        with mock.patch.object(gate.gatelib, "run", return_value=done(1, stderr="boom")):
            said = refused(gate.rendered, self.root)
        self.assertIn("kustomize build dashboards/base failed", said)
        self.assertIn("boom", said)

    def group(self, *rules_, name="g", interval="1m"):
        return {"metadata": {"name": name}, "spec": {"interval": interval, "rules": list(rules_)}}

    def test_each_rule_is_read_by_uid_with_where_it_is(self):
        rules, unrun, findings = gate.rules_of(
            [("dashboards/base", self.group(rule(), rule(uid="s", title=None)))]
        )
        self.assertEqual(sorted(rules), ["r", "s"])
        self.assertEqual(rules["r"].where, "dashboards/base: g/R")
        self.assertEqual(rules["s"].where, "dashboards/base: g/s")
        self.assertEqual((unrun, findings), (set(), []))

    def test_a_rule_it_cannot_run_is_a_finding_and_its_uid_is_kept(self):
        rules, unrun, findings = gate.rules_of(
            [("root", self.group(rule(uid="x", noDataState="NoData"), rule(uid=None)))]
        )
        self.assertEqual(rules, {})
        self.assertEqual(unrun, {"x"})
        self.assertEqual(len(findings), 2)

    def test_a_uid_rendered_twice_alike_is_one_rule(self):
        rules, _, findings = gate.rules_of([("a", self.group(rule())), ("b", self.group(rule()))])
        self.assertEqual((list(rules), findings), (["r"], []))
        self.assertEqual(rules["r"].where, "a: g/R")

    def test_a_uid_rendered_twice_differently_is_a_finding(self):
        _, _, findings = gate.rules_of(
            [("a", self.group(rule())), ("b", self.group(rule(), interval="5m"))]
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("share the uid r and differ", findings[0])

    def test_a_group_with_nothing_in_it(self):
        self.assertEqual(gate.rules_of([("a", {})]), ({}, set(), []))


TEST = {
    "rule": "r",
    "name": "fires",
    "step": "1m",
    "series": ['up{job="a"} 0x10'],
    "alerts": [{"at": "5m", "firing": [{"job": "a"}]}, {"at": "0s", "firing": []}],
}


def test_with(**changes):
    out = copy.deepcopy(TEST)
    out.update(changes)
    return out


class ReadingATest(unittest.TestCase):
    def test_a_test_is_read_whole(self):
        got = gate.parse_test(test_with(), "dashboards/tests/x.yaml", 0)
        self.assertEqual(got.rule, "r")
        self.assertEqual(got.load, 'load 1m\n  up{job="a"} 0x10\n')
        self.assertEqual(
            got.alerts,
            (gate.Alert(300, frozenset({labels(job="a")})), gate.Alert(0, frozenset())),
        )
        self.assertEqual(got.where, "dashboards/tests/x.yaml: fires")

    def assertUnreadable(self, raw, says):
        with self.assertRaises(gate.Unreadable) as caught:
            gate.parse_test(raw, "x.yaml", 2)
        self.assertIn(says, str(caught.exception))

    def test_a_test_with_other_keys(self):
        self.assertUnreadable(["a list"], "x.yaml: test 3 has list")
        self.assertUnreadable({**test_with(), "extra": 1}, "'extra'")
        raw = test_with()
        del raw["step"]
        self.assertUnreadable(raw, "where a test carries exactly")

    def test_a_rule_or_a_name_that_is_not_a_string(self):
        self.assertUnreadable(test_with(rule=None), "`rule` is None")
        self.assertUnreadable(test_with(name=" "), "`name` is ' '")

    def test_a_step_that_is_no_duration_or_none_at_all(self):
        self.assertUnreadable(test_with(step="1"), "`step: '1'`")
        self.assertUnreadable(test_with(step="0s"), "longer than 0s")

    def test_series_that_list_nothing_to_load(self):
        for series in ("up 1", [], ["up 1", " "], [1]):
            self.assertUnreadable(test_with(series=series), "where it lists the series to load")

    def test_alerts_that_say_nothing(self):
        nothing: list[object] = [None, []]
        for alerts in nothing:
            self.assertUnreadable(test_with(alerts=alerts), "where it lists when the rule fires")

    def test_an_alert_that_is_not_one(self):
        self.assertUnreadable(test_with(alerts=["5m"]), "x.yaml: fires: an alert is '5m'")
        self.assertUnreadable(test_with(alerts=[{"at": "5m"}]), "carries exactly `at` and `firing`")
        self.assertUnreadable(
            test_with(alerts=[{"at": 5, "firing": []}]), "`at: 5` is not a duration"
        )
        self.assertUnreadable(
            test_with(alerts=[{"at": "5m", "firing": {}}]), "`firing` at 5m is {}"
        )

    def test_labels_that_are_not_strings(self):
        for firing in (["job"], [{"job": 1}], [{1: "a"}]):
            self.assertUnreadable(
                test_with(alerts=[{"at": "5m", "firing": firing}]), "a mapping of strings names one"
            )


class ReadingTheTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)

    def write(self, name, *docs):
        (self.dir / name).write_text(yaml.safe_dump_all(docs))

    def test_every_test_in_every_file_is_read(self):
        self.write("a.yaml", {"tests": [test_with(), test_with(name="other")]})
        self.write("b.yaml", {"tests": [test_with(rule="s")]})
        (self.dir / "notes.txt").write_text("not a test")
        got = gate.read_tests(self.dir)
        self.assertEqual(
            [(t.rule, t.name) for t in got], [("r", "fires"), ("r", "other"), ("s", "fires")]
        )

    def test_a_directory_that_is_not_there(self):
        self.assertIn("does not exist", refused(gate.read_tests, self.dir / "missing"))

    def test_a_directory_with_no_test_file(self):
        self.assertIn("holds no test file", refused(gate.read_tests, self.dir))

    def test_a_directory_whose_files_hold_no_test(self):
        self.write("a.yaml", {"tests": []})
        self.assertIn("holds no test.", refused(gate.read_tests, self.dir))

    def test_a_file_that_is_not_one_tests_list(self):
        cases: list[tuple[object, ...]] = [
            ({"tests": []}, {"tests": []}),
            (["tests"],),
            ({"tests": [], "x": 1},),
            ({"tests": {}},),
        ]
        for docs in cases:
            self.write("a.yaml", *docs)
            said = refused(gate.read_tests, self.dir)
            self.assertIn("is not one document carrying a `tests` list", said, docs)

    def test_every_unreadable_test_is_named_before_it_refuses(self):
        self.write("a.yaml", {"tests": [test_with(step="1"), test_with(), test_with(rule=None)]})
        said = refused(gate.read_tests, self.dir)
        self.assertIn("test 1: `step: '1'`", said)
        self.assertIn("test 3: `rule` is None", said)

    def test_two_tests_of_a_rule_with_one_name(self):
        self.write("a.yaml", {"tests": [test_with()]})
        self.write("b.yaml", {"tests": [test_with()]})
        said = refused(gate.read_tests, self.dir)
        self.assertIn("b.yaml and ", said)
        self.assertIn("a.yaml both name a test of r 'fires'", said)


class TheEvaluations(unittest.TestCase):
    def test_a_firing_rests_on_every_evaluation_back_across_the_for(self):
        alert = gate.Alert(600, frozenset())
        self.assertEqual(gate.evaluations_at(made(hold=0), alert), [600])
        self.assertEqual(gate.evaluations_at(made(hold=300), alert), [600, 540, 480, 420, 360, 300])
        # A `for` that is not a whole number of intervals rests on one more.
        self.assertEqual(
            gate.evaluations_at(made(hold=300, interval=120), alert), [600, 480, 360, 240]
        )

    def test_the_request_asks_each_test_once_at_every_time_its_alerts_rest_on(self):
        rules = {"r": made(hold=120), "s": made(uid="s", expr="down")}
        tests = [a_test(alerts=((60, ()), (180, ()))), a_test("s", alerts=((0, ()),))]
        self.assertEqual(
            gate.request(rules, tests),
            [
                {
                    "id": "0",
                    "load": "load 1m\n  up 0\n",
                    "expr": "up == 0",
                    "at": [0, 60, 120, 180],
                },
                {"id": "1", "load": "load 1m\n  up 0\n", "expr": "down", "at": [0]},
            ],
        )

    def test_the_program_is_built_where_it_is_asked_to_be(self):
        dest = pathlib.Path("/tmp/x")
        with mock.patch.object(gate.gatelib, "run", return_value=done()) as run:
            self.assertEqual(gate.build_program(dest), dest / "promrules")
        self.assertEqual(run.call_args.args[0], ["go", "build", "-o", "/tmp/x/promrules", "."])
        self.assertEqual(run.call_args.kwargs["cwd"], gate.PROGRAM_DIR)

    def test_a_program_that_does_not_build_cannot_run_anything(self):
        with mock.patch.object(gate.gatelib, "run", return_value=done(1, stderr="no Go")):
            self.assertIn(
                "scripts/promrules does not build:\nno Go",
                refused(gate.build_program, pathlib.Path("/x")),
            )


ASKED = [
    {"id": "0", "load": "", "expr": "up", "at": [0, 60]},
    {"id": "1", "load": "", "expr": "up", "at": [0]},
]


class TheEvaluatorsAnswer(unittest.TestCase):
    def answer(self, stdout, returncode=0):
        with mock.patch.object(
            gate.gatelib, "run", return_value=done(returncode, stdout, "stderr")
        ) as run:
            return gate.evaluate(pathlib.Path("/bin/promrules"), ASKED), run

    def refuses(self, stdout, says, returncode=0):
        with mock.patch.object(
            gate.gatelib, "run", return_value=done(returncode, stdout, "stderr")
        ):
            self.assertIn(says, refused(gate.evaluate, pathlib.Path("/bin/promrules"), ASKED))

    def results(self, *results):
        return json.dumps({"results": list(results)})

    def test_each_answer_is_matched_to_its_evaluation(self):
        good = self.results(
            {"id": "0", "points": [point(0), point(60)]},
            {"id": "1", "error": "load", "points": []},
        )
        got, run = self.answer(good)
        self.assertEqual(sorted(got), ["0", "1"])
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), {"evaluations": ASKED})
        self.assertEqual(run.call_args.args[0], ["/bin/promrules", "evaluate"])

    def test_an_evaluator_that_fails_or_answers_no_list(self):
        self.refuses("", "promrules evaluate exited 2:\nstderr", returncode=2)
        self.refuses("not json", "answered with no JSON")
        self.refuses("[]", "answered no list of results")
        self.refuses('{"results": {}}', "answered no list of results")
        self.refuses('{"results": ["0"]}', "answered no list of results")

    def test_an_answer_that_cannot_be_matched_to_the_tests(self):
        once = {"id": "0", "points": [point(0), point(60)]}
        self.refuses(self.results(once), "did not answer each evaluation once")
        self.refuses(
            self.results(once, once, {"id": "1", "points": [point(0)]}),
            "did not answer each evaluation once",
        )
        self.refuses(
            self.results(once, {"id": "2", "points": []}), "did not answer each evaluation once"
        )

    def test_points_at_other_times_than_asked(self):
        one = {"id": "1", "points": [point(0)]}
        for points in (None, [point(0)], [point(60), point(0)], ["0", point(60)]):
            self.refuses(
                self.results({"id": "0", "points": points}, one),
                "answered evaluation 0 at other times than it was asked",
            )


class Judging(unittest.TestCase):
    def judge(self, rule_, alerts, *points, error=None):
        result = {"points": list(points)}
        if error:
            result["error"] = error
        return gate.judge(rule_, a_test(alerts=alerts), result)

    def test_a_series_that_did_not_load(self):
        self.assertEqual(
            self.judge(made(), ((0, ()),), error="bad load"),
            ["dashboards/tests/x.yaml: t (r): its series did not load: bad load"],
        )

    def test_a_query_that_failed_is_named_at_each_time_and_nothing_is_compared(self):
        got = self.judge(
            made(), ((60, (labels(job="a"),)),), point(0, error="parse"), point(60, error="parse")
        )
        self.assertEqual(
            got,
            [
                "dashboards/tests/x.yaml: t (r): the query failed at 0s: parse",
                "dashboards/tests/x.yaml: t (r): the query failed at 1m: parse",
            ],
        )

    def test_a_series_fires_where_the_test_says(self):
        firing = (("__name__", "up"), ("job", "a"))
        self.assertEqual(
            self.judge(
                made(), ((0, (labels(job="a"),)),), point(0, (firing, "1"), ((("job", "b"),), "0"))
            ),
            [],
        )

    def test_a_series_that_fires_otherwise_is_named_with_both_sides(self):
        got = self.judge(
            made(), ((0, ()),), point(0, ((("job", "a"),), "1"), ((("job", "b"),), "1"))
        )
        self.assertEqual(
            got,
            [
                'dashboards/tests/x.yaml: t (r): at 0s it fires for {job="a"}, {job="b"}, '
                "and the test says nothing"
            ],
        )

    def test_a_series_fires_only_once_it_has_held_across_the_for(self):
        held = made(hold=120)
        a = ((("job", "a"),), "1")
        b = ((("job", "b"),), "1")
        points = (point(0, a), point(60, a, b), point(120, a, b))
        self.assertEqual(self.judge(held, ((120, (labels(job="a"),)),), *points), [])
        got = self.judge(held, ((120, (labels(job="a"), labels(job="b"))),), *points)
        self.assertEqual(len(got), 1)
        self.assertIn('fires for {job="a"}, and the test says {job="a"}, {job="b"}', got[0])

    def test_a_firing_that_would_rest_on_an_evaluation_before_the_first_never_happened(self):
        a = ((("job", "a"),), "1")
        self.assertEqual(self.judge(made(hold=120), ((60, ()),), point(0, a), point(60, a)), [])

    def test_a_value_that_does_not_hold_does_not_fire(self):
        self.assertEqual(
            self.judge(
                made(threshold=5.0), ((0, ()),), point(0, ((), "NaN"), ((("a", "b"),), "5"))
            ),
            [],
        )

    def test_alerts_are_shown_in_a_fixed_order(self):
        self.assertEqual(gate.show([]), "nothing")
        self.assertEqual(gate.show([labels(b="2", a="1"), labels()]), '{a="1", b="2"}, {}')


class TheEngine(unittest.TestCase):
    def test_the_engine_is_named_from_the_go_mod_pin(self):
        self.assertRegex(gate.engine(), r"^Prometheus module v\d+\.\d+\.\d+$")

    def test_a_go_mod_without_the_pin_names_it_by_where_it_is(self):
        with tempfile.TemporaryDirectory() as tmp:
            pathlib.Path(tmp, "go.mod").write_text(
                "module x\n\nrequire github.com/other/thing v1.0.0\n"
            )
            with mock.patch.object(gate, "PROGRAM_DIR", pathlib.Path(tmp)):
                self.assertEqual(gate.engine(), "the Prometheus module its go.mod pins")
            pathlib.Path(tmp, "go.mod").write_text(
                "require (\n\tgithub.com/prometheus/prometheus v0.1.0\n)\n"
            )
            with mock.patch.object(gate, "PROGRAM_DIR", pathlib.Path(tmp)):
                self.assertEqual(gate.engine(), "Prometheus module v0.1.0")


class Coverage(unittest.TestCase):
    rules = {"r": made(), "s": made(uid="s", where="b: g/S")}

    def test_every_rule_fires_and_stays_quiet_in_its_tests(self):
        tests = [
            a_test(alerts=((0, ()),)),
            a_test(alerts=((60, (labels(),)),), name="u"),
            a_test("s", alerts=((0, ()), (60, (labels(),)))),
        ]
        tested, findings = gate.coverage(self.rules, set(), tests)
        self.assertEqual(findings, [])
        self.assertEqual({k: len(v) for k, v in tested.items()}, {"r": 2, "s": 1})

    def test_what_is_missing(self):
        tests = [
            a_test(alerts=((0, ()),)),
            a_test("gone", alerts=((0, ()),)),
            a_test("unrun", alerts=((0, ()),)),
        ]
        tested, findings = gate.coverage(self.rules, {"unrun"}, tests)
        self.assertEqual(
            findings,
            [
                "dashboards/tests/x.yaml: t tests gone, which no root renders",
                "dashboards/base: g/R (r) is never tested firing, so nothing shows it can",
                "b: g/S (s) has no test in dashboards/tests",
            ],
        )
        self.assertEqual(list(tested), ["r"])

    def test_a_rule_only_ever_tested_firing(self):
        _, findings = gate.coverage({"r": made()}, set(), [a_test(alerts=((0, (labels(),)),))])
        self.assertEqual(
            findings, ["dashboards/base: g/R (r) is never tested quiet, so nothing shows it stops"]
        )


class Reporting(unittest.TestCase):
    def report(self, findings):
        out = io.StringIO()
        tested = {"r": [a_test(alerts=((0, ()), (60, ())))]}
        with contextlib.redirect_stdout(out):
            code = gate.report({"r": made(), "s": made(uid="s")}, tested, findings)
        return code, out.getvalue()

    def test_a_clean_run_says_what_it_claims_and_what_it_does_not(self):
        code, said = self.report([])
        self.assertEqual(code, 0)
        self.assertRegex(said, r"ok    r +1 test\(s\)")
        self.assertRegex(said, r"ok    s +0 test\(s\)")
        self.assertIn("2 rule(s), 1 test(s), 2 expectation(s)", said)
        self.assertIn("are outside this claim", said)

    def test_a_finding_fails_the_run_and_marks_its_rule(self):
        code, said = self.report(["x.yaml: t (r): at 0s it fires for nothing"])
        self.assertEqual(code, 1)
        self.assertRegex(said, r"FAIL  r ")
        self.assertRegex(said, r"ok    s ")
        self.assertIn("1 finding(s):\n  - x.yaml: t (r)", said)


class TheWholeRun(unittest.TestCase):
    def run_main(self, groups, tests, results=None):
        root = roots.Root(roots.ROOT / "dashboards" / "base")
        out = io.StringIO()
        with (
            mock.patch.object(gate.gatelib, "require") as require,
            mock.patch.object(gate.dashboard_roots, "roots", return_value=[root]),
            mock.patch.object(gate, "rendered", return_value=groups),
            mock.patch.object(gate, "read_tests", return_value=tests),
            mock.patch.object(gate, "build_program", return_value=pathlib.Path("/bin/promrules")),
            mock.patch.object(gate, "evaluate", return_value=results or {}) as evaluate,
            contextlib.redirect_stdout(out),
        ):
            try:
                code = gate.main()
            except SystemExit as exc:
                code = exc.code
        require.assert_called_once_with("kustomize", "go")
        return code, out.getvalue(), evaluate

    def group(self, *rules_):
        return {"metadata": {"name": "g"}, "spec": {"interval": "1m", "rules": list(rules_)}}

    def test_every_rule_runs_against_its_tests(self):
        tests = [a_test(alerts=((0, (labels(job="a"),)), (60, ())))]
        firing = {"id": "0", "points": [point(0, ((("job", "a"),), "1")), point(60)]}
        code, said, evaluate = self.run_main(
            [self.group(rule(**{"for": "0s"}))], tests, {"0": firing}
        )
        self.assertEqual(code, 0, said)
        self.assertEqual(evaluate.call_args.args[1][0]["at"], [0, 60])

    def test_a_rule_that_fires_otherwise_fails_the_run(self):
        tests = [a_test(alerts=((0, (labels(job="a"),)), (60, ())))]
        quiet = {"id": "0", "points": [point(0), point(60)]}
        code, said, _ = self.run_main([self.group(rule(**{"for": "0s"}))], tests, {"0": quiet})
        self.assertEqual(code, 1)
        self.assertIn('at 0s it fires for nothing, and the test says {job="a"}', said)

    def test_a_rule_it_cannot_run_and_its_tests(self):
        tests = [a_test(alerts=((0, ()),))]
        code, said, evaluate = self.run_main([self.group(rule(noDataState="NoData"))], tests)
        self.assertEqual(code, 1)
        self.assertIn("noDataState 'NoData'", said)
        self.assertNotIn("which no root renders", said)
        self.assertEqual(evaluate.call_args.args[1], [])

    def test_no_rule_rendered_is_nothing_examined(self):
        code, said, _ = self.run_main([self.group()], [a_test()])
        self.assertEqual(code, gate.gatelib.CANNOT_RUN)
        self.assertIn("renders an alert rule", said)


if __name__ == "__main__":
    unittest.main()
