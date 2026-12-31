"""Unit tests for scripts/check-rate-denominators.py.

The gate refuses a ratio that divides by a rate floored with clamp_min or filtered
above zero, in the rules and on the boards in this tree, and a tile that asks for a
ratio of events over a time range. These hold the floors and the filters it finds in
a divisor, the divisors it leaves alone, the tiles it takes for ranged, the
expressions it reads out of a root's render, and the run, whole, over renders
written for the case and over the shipped tree.
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import tempfile
import unittest
from unittest import mock

import yaml
from gateloader import load

gate = load("check-rate-denominators")
roots = gate.dashboard_roots

RATE = "sum(rate(total[5m]))"


def group(*exprs: str, title: str = "Burn") -> dict:
    return {
        "kind": gate.RULE_GROUP,
        "metadata": {"name": "slo"},
        "spec": {"rules": [{"title": title, "data": [{"model": {"expr": e}} for e in exprs]}]},
    }


def board(*exprs: str, kind: str = "timeseries", **query: bool) -> dict:
    panels = [
        {"type": kind, "title": f"Panel {n}", "targets": [{"expr": e, **query}]}
        for n, e in enumerate(exprs, 1)
    ]
    return {
        "kind": gate.BOARD,
        "metadata": {"name": "b"},
        "spec": {"json": json.dumps({"panels": panels})},
    }


class FlooredDivisors(unittest.TestCase):
    """Each shape a floored rate divisor can take, and each floor that is not one."""

    def test_a_rate_divided_by_its_floored_total_is_found_as_written(self):
        expr = f"sum(rate(bad[5m])) / clamp_min({RATE}, 0.001)"
        self.assertEqual(gate.floored_divisors(expr), [f"clamp_min({RATE}, 0.001)"])

    def test_a_divisor_filtered_to_positive_or_unguarded_is_not(self):
        for divisor in (f"({RATE} > 0)", RATE):
            with self.subTest(divisor=divisor):
                self.assertEqual(gate.floored_divisors(f"sum(rate(bad[5m])) / {divisor}"), [])

    def test_vector_matching_in_either_case_is_looked_past(self):
        for matching in (
            "on(job)",
            "ignoring(le) group_left(code)",
            "on(job) group_right",
            "ON() GROUP_LEFT()",
        ):
            # A sign after the matching belongs to the divisor and does not end it.
            for sign in ("", "-"):
                with self.subTest(matching=matching, sign=sign):
                    expr = f"x / {matching} {sign}clamp_min({RATE}, 0.001)"
                    self.assertEqual(gate.floored_divisors(expr), [f"clamp_min({RATE}, 0.001)"])

    def test_a_floor_anywhere_in_the_divisor_is_a_floor(self):
        for divisor in (
            f"((clamp_min({RATE}, 0.001)))",
            f"(clamp_min({RATE}, 0.001) > 0)",
            f"(clamp_min({RATE}, 0.001) * 2)",
            f"(60 * clamp_min({RATE}, 0.001))",
            "sum(clamp_min(rate(total[5m]), 0.001))",
            "sum by (job) (clamp_min(rate(total[5m]), 0.001))",
            f"scalar(clamp_min({RATE}, 0.001))",
            f"+clamp_min({RATE}, 0.001)",
            f"2 ^ clamp_min({RATE}, 0.001)",
            f"clamp({RATE}, 0.001, 1000)",
            f"clamp_min({RATE}, 0.001) or y",
        ):
            with self.subTest(divisor=divisor):
                self.assertEqual(len(gate.floored_divisors(f"x / {divisor}")), 1)

    def test_a_floor_past_the_divisor_is_not_in_it(self):
        # The division ends at the next operator: each of these divides by 2, or by y.
        for rest in (
            f"2 * clamp_min({RATE}, 0.001)",
            f"y OR clamp_min({RATE}, 0.001)",
            f"y unless clamp_min({RATE}, 0.001)",
        ):
            with self.subTest(rest=rest):
                self.assertEqual(gate.floored_divisors(f"x / {rest}"), [])
        self.assertEqual(gate.floored_divisors(f"max(x / 2, clamp_min({RATE}, 0.001))"), [])
        self.assertEqual(gate.floored_divisors(f"(x / 2) + clamp_min({RATE}, 0.001)"), [])

    def test_a_floor_inside_two_divisors_is_one_finding(self):
        self.assertEqual(len(gate.floored_divisors(f"x / (y / clamp_min({RATE}, 0.001))")), 1)

    def test_every_function_that_counts_events_over_a_window_is_a_rate(self):
        for events in (
            "rate(y[5m])",
            "irate(y[5m])",
            "increase(y[30d])",
            "max_over_time(rate(y[5m])[1h:5m])",
        ):
            with self.subTest(events=events):
                self.assertEqual(len(gate.floored_divisors(f"x / clamp_min({events}, 1)")), 1)

    def test_a_floor_under_anything_else_is_not_a_rate_denominator(self):
        for value in (
            'kube_field{field="monthlyUsd"}',
            "avg_over_time(replicas[1h])",
            'y{by="rate"}',
            "rate",
        ):
            with self.subTest(value=value):
                self.assertEqual(
                    gate.floored_divisors(f"x / ignoring(field) clamp_min({value}, 1)"), []
                )

    def test_a_floor_whose_value_is_read_from_a_rate_floors_no_rate(self):
        expr = "x / clamp_min(kube_field, scalar(sum(rate(y[5m]))))"
        self.assertEqual(gate.floored_divisors(expr), [])

    def test_a_floor_that_divides_nothing_is_left_alone(self):
        self.assertEqual(gate.floored_divisors(f"clamp_min(1 - (x / ({RATE} > 0)), 0)"), [])

    def test_quoted_text_cannot_open_or_close_anything(self):
        # A bracket inside a label value does not end the floor's argument.
        self.assertEqual(len(gate.floored_divisors('x / clamp_min(rate(y{l=")"}[5m]), 1)')), 1)
        self.assertEqual(gate.floored_divisors('x / clamp_min(y{l=","}, rate(z[5m]))'), [])
        # A division written inside a label value divides nothing.
        self.assertEqual(gate.floored_divisors('x{l="/ clamp_min(rate(y[5m]), 1)"} / z'), [])
        self.assertEqual(gate.floored_divisors(f'x{{path=~"/a(b"}} / ({RATE} > 0)'), [])

    def test_a_comment_is_white_space(self):
        expr = f"x / # (the total\n clamp_min({RATE}, 0.001)"
        self.assertEqual(len(gate.floored_divisors(expr)), 1)
        self.assertEqual(gate.floored_divisors(f"x / y # / clamp_min({RATE}, 0.001)"), [])

    def test_a_divisor_cut_off_by_the_end_of_the_expression(self):
        for expr, found in (
            ("x /", []),
            ("x / on", []),
            ("x / clamp_min", []),
            ("x / clamp_min(rate(y[5m])", ["clamp_min(rate(y[5m])"]),
            ("x / (clamp_min(rate(y[5m]), 1)", ["clamp_min(rate(y[5m]), 1)"]),
        ):
            with self.subTest(expr=expr):
                self.assertEqual(gate.floored_divisors(expr), found)

    def test_a_first_argument_without_a_comma_is_the_whole_call(self):
        self.assertEqual(len(gate.floored_divisors("x / clamp_min(rate(y[5m]))")), 1)


class FilteredDivisors(unittest.TestCase):
    """Which comparisons in a divisor leave a quiet window without a ratio."""

    def test_the_filter_to_positive_is_not_a_finding(self):
        for divisor in (
            f"({RATE} > 0)",
            f"({RATE}>0)",
            f"(({RATE} > 0) * 60)",
            "sum(rate(total[5m]) > 0)",
            RATE,
        ):
            with self.subTest(divisor=divisor):
                self.assertEqual(gate.filtered_divisors(f"sum(rate(bad[5m])) / {divisor}"), [])

    def test_any_other_comparison_is_found_as_written(self):
        for cut in (
            "> 0.05",
            "> 1",
            "> 60",
            ">= 0",
            ">= 0.05",
            "> bool 0",
            "< 0",
            "<= 1",
            "> scalar(floor)",
        ):
            for divisor in (
                f"({RATE} {cut})",
                f"on(job) ({RATE} {cut})",
                f"sum(rate(total[5m]) {cut})",
            ):
                with self.subTest(divisor=divisor):
                    self.assertEqual(gate.filtered_divisors(f"x / {divisor}"), [cut])

    def test_every_filter_of_a_divisor_is_found_once(self):
        expr = f"x / (y / (({RATE} > 0.05) + (rate(z[5m]) > 0) + (rate(z[5m]) > 2)))"
        self.assertEqual(gate.filtered_divisors(expr), ["> 0.05", "> 2"])

    def test_a_comparison_outside_the_divisor_is_no_filter_of_it(self):
        for expr in (
            f"x / ({RATE} > 0) > 0.05",
            f"(x / ({RATE} > 0)) * ({RATE} > bool 0.05)",
            f"x / ({RATE} > 0) and {RATE} > 0.05",
            f"{RATE} > 0.05",
        ):
            with self.subTest(expr=expr):
                self.assertEqual(gate.filtered_divisors(expr), [])

    def test_a_divisor_that_counts_no_events_may_be_filtered(self):
        self.assertEqual(gate.filtered_divisors("spend / (budget > 100)"), [])

    def test_quoted_text_and_a_comment_compare_nothing(self):
        expr = 'x / (sum(rate(y{l="> 5"}[5m])) > # > 5\n 0)'
        self.assertEqual(gate.filtered_divisors(expr), [])

    def test_a_filter_cut_off_by_the_end_of_the_expression(self):
        for expr, found in (
            ("x / (rate(y[5m]) >", [">"]),
            ("x / (rate(y[5m]) >=", [">="]),
            ("x / (rate(y[5m]) > 0", []),
            ("x / (rate(y[5m]) > 5", ["> 5"]),
        ):
            with self.subTest(expr=expr):
                self.assertEqual(gate.filtered_divisors(expr), found)


class Tiles(unittest.TestCase):
    """Which panels show one value, and which queries run over a time range."""

    def test_a_tile_whose_query_runs_over_the_range(self):
        for kind in ("stat", "gauge", "bargauge"):
            for query in (
                {},
                {"instant": False},
                {"range": True},
                {"instant": True, "range": True},
            ):
                with self.subTest(kind=kind, query=query):
                    self.assertTrue(gate.ranged_tile(query, {"type": kind}))
            for query in ({"instant": True}, {"instant": True, "range": False}):
                with self.subTest(kind=kind, query=query):
                    self.assertFalse(gate.ranged_tile(query, {"type": kind}))

    def test_a_panel_that_draws_the_range_is_no_tile(self):
        for panel in ({"type": "timeseries"}, {"type": "table"}, {}):
            with self.subTest(panel=panel):
                self.assertFalse(gate.ranged_tile({}, panel))

    def test_a_division_by_the_events_of_a_window(self):
        for expr in (
            f"bad / ({RATE} > 0)",
            f"bad / {RATE}",
            f"clamp_min(1 - (bad / ({RATE} > 0)) / 0.01, 0)",
            "bad / increase(total[30d])",
        ):
            with self.subTest(expr=expr):
                self.assertTrue(gate.divides_by_events(expr))
        for expr in (RATE, f"{RATE} / 60", "spend / clamp_min(budget, 1)", "x{l='/ rate(y[5m])'}"):
            with self.subTest(expr=expr):
                self.assertFalse(gate.divides_by_events(expr))


class Expressions(unittest.TestCase):
    """What a root's render holds for the gate to read."""

    ROOT = roots.Root(roots.ROOT / "dashboards" / "hub")

    def test_every_query_of_every_rule_and_every_board_expression(self):
        docs = [
            group("a", "b", title="Burn"),
            board("c", "d"),
            {
                "kind": gate.BOARD,
                "metadata": {"name": "imported"},
                "spec": {"grafanaCom": {"id": 1}},
            },
            {"kind": "ConfigMap", "metadata": {"name": "c"}},
            {"kind": gate.RULE_GROUP, "spec": {"rules": [{"data": [{"model": {}}, {}]}]}},
        ]
        found = gate.expressions(self.ROOT, docs)
        self.assertEqual([e.expr for e in found], ["a", "b", "c", "d"])
        self.assertEqual(found[0].where, "dashboards/hub GrafanaAlertRuleGroup/slo Burn")
        self.assertEqual(found[2].where, "dashboards/hub GrafanaDashboard/b Panel 1")
        self.assertEqual([e.ranged_tile for e in found], [False] * 4)

    def test_a_tile_is_read_with_the_query_it_shows(self):
        ranged, instant = board("a", kind="stat"), board("a", kind="stat", instant=True)
        found = gate.expressions(self.ROOT, [ranged, instant])
        self.assertEqual([e.ranged_tile for e in found], [True, False])

    def test_board_json_that_does_not_parse_stops_the_gate(self):
        broken = {"kind": gate.BOARD, "metadata": {"name": "b"}, "spec": {"json": "{"}}
        with (
            contextlib.redirect_stdout(io.StringIO()) as out,
            self.assertRaises(SystemExit) as raised,
        ):
            gate.expressions(self.ROOT, [broken])
        self.assertEqual(raised.exception.code, gate.gatelib.CANNOT_RUN)
        self.assertIn("whose JSON does not parse", out.getvalue())

    def test_walk_reads_expr_strings_at_any_depth(self):
        node = {"a": [{"expr": "x"}, {"expr": 3}, {"b": {"expr": "y"}}], "c": "expr"}
        self.assertEqual([q["expr"] for q, _ in gate.walk(node, {})], ["x", "y"])

    def test_walk_pairs_a_query_with_the_panel_it_is_on(self):
        stat = {"title": "s", "targets": [{"expr": "x"}]}
        row = {"title": "r", "targets": [], "panels": [stat]}
        node = {"panels": [row], "templating": {"list": [{"expr": "y"}]}}
        found = [(q["expr"], panel.get("title")) for q, panel in gate.walk(node, {})]
        self.assertEqual(found, [("x", "s"), ("y", None)])


class Rendered(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)

    def test_every_object_a_root_builds(self):
        (self.dir / "all.yaml").write_text(yaml.safe_dump_all([group("x"), board("y")]))
        (self.dir / "kustomization.yaml").write_text("resources:\n  - all.yaml\n")
        self.assertEqual(
            sorted(d["kind"] for d in gate.rendered(roots.Root(self.dir))),
            sorted([gate.BOARD, gate.RULE_GROUP]),
        )

    def test_a_root_that_does_not_build_stops_the_gate(self):
        with (
            contextlib.redirect_stdout(io.StringIO()) as out,
            self.assertRaises(SystemExit) as raised,
        ):
            gate.rendered(roots.Root(self.dir))
        self.assertEqual(raised.exception.code, gate.gatelib.CANNOT_RUN)
        self.assertIn("failed, so what it delivers could not be read", out.getvalue())


class Main(unittest.TestCase):
    ROOT = roots.Root(roots.ROOT / "dashboards" / "hub")

    def run_over(self, docs) -> tuple[int, str]:
        with (
            mock.patch.object(gate.gatelib, "require"),
            mock.patch.object(gate.dashboard_roots, "roots", return_value=[self.ROOT]),
            mock.patch.object(gate, "rendered", return_value=docs),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            code = gate.main()
        return code, out.getvalue()

    def test_ratios_over_positive_rates_pass(self):
        code, out = self.run_over([group(f"bad / ({RATE} > 0)"), board("x")])
        self.assertEqual(code, 0, out)
        self.assertIn("2 expression(s) read", out)

    def test_a_floored_divisor_fails_the_run_and_is_named(self):
        code, out = self.run_over([group(f"bad / clamp_min({RATE}, 0.001)")])
        self.assertEqual(code, 1, out)
        self.assertIn("✗ 1 ratio(s) divide by a rate floored with clamp_min", out)
        self.assertIn(f"GrafanaAlertRuleGroup/slo Burn: divides by clamp_min({RATE}, 0.001)", out)

    def test_a_filtered_divisor_fails_the_run_and_is_named(self):
        code, out = self.run_over([group(f"bad / ({RATE} > 0.05)")])
        self.assertEqual(code, 1, out)
        self.assertIn("✗ 1 ratio(s) divide by a rate filtered by more than `> 0`", out)
        self.assertIn("GrafanaAlertRuleGroup/slo Burn: divides by the rate where it is > 0.05", out)

    def test_a_ranged_tile_of_a_ratio_fails_the_run_and_is_named(self):
        ratio = f"bad / ({RATE} > 0)"
        code, out = self.run_over([board("up", ratio, kind="stat")])
        self.assertEqual(code, 1, out)
        self.assertIn("✗ 1 tile(s) query a ratio of events over the board's time range", out)
        self.assertIn("  - dashboards/hub GrafanaDashboard/b Panel 2\n", out)
        for passes in (board(ratio), board(ratio, kind="stat", instant=True)):
            with self.subTest(passes=passes):
                code, out = self.run_over([passes])
                self.assertEqual(code, 0, out)

    def test_a_run_reports_both_findings(self):
        code, out = self.run_over([board(f"bad / clamp_min({RATE}, 1)", kind="gauge")])
        self.assertEqual(code, 1, out)
        self.assertIn("✗ 1 ratio(s) divide by", out)
        self.assertIn("✗ 1 tile(s) query", out)

    def test_roots_rendering_no_expression_stop_the_gate(self):
        code, out = self.run_over([{"kind": "ConfigMap"}])
        self.assertEqual(code, gate.gatelib.CANNOT_RUN, out)
        self.assertIn("renders a PromQL expression this gate reads", out)


class TheShippedTree(unittest.TestCase):
    def test_no_ratio_in_the_catalog_divides_by_a_floored_or_filtered_rate(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = gate.main()
        self.assertEqual(code, 0, out.getvalue())


if __name__ == "__main__":
    unittest.main()
