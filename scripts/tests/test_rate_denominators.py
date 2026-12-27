"""Unit tests for scripts/check-rate-denominators.py.

The gate refuses a ratio that divides by a rate floored with clamp_min, in the
rules and on the boards in this tree. These hold the divisor it finds in each
shape PromQL can write one, the divisors it leaves alone, the expressions it
reads out of a root's render, and the run, whole, over renders written for the
case and over the shipped tree.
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


def board(*exprs: str) -> dict:
    panels = [{"targets": [{"expr": e}]} for e in exprs]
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

    def test_vector_matching_and_wrapping_parentheses_are_looked_through(self):
        for divisor in (
            f"on(job) clamp_min({RATE}, 0.001)",
            f"ignoring(le) group_left(code) clamp_min({RATE}, 0.001)",
            f"group_right clamp_min({RATE}, 0.001)",
            f"((clamp_min({RATE}, 0.001)))",
        ):
            with self.subTest(divisor=divisor):
                self.assertEqual(len(gate.floored_divisors(f"x / {divisor}")), 1)

    def test_parentheses_holding_more_than_the_floor_are_another_divisor(self):
        for divisor in (f"(clamp_min({RATE}, 0.001) * 2)", f"({RATE} > 0)", "(1)", "((x) + 1)"):
            with self.subTest(divisor=divisor):
                self.assertEqual(gate.floored_divisors(f"x / {divisor}"), [])

    def test_a_subquery_is_a_range_too(self):
        self.assertEqual(len(gate.floored_divisors("x / clamp_min(max_over_time(y[1h:5m]), 1)")), 1)

    def test_a_floor_under_an_instant_value_is_not_a_rate_denominator(self):
        expr = 'spend / ignoring(field) clamp_min(kube_field{field="monthlyUsd"}, 1)'
        self.assertEqual(gate.floored_divisors(expr), [])

    def test_a_floor_whose_value_is_read_from_a_rate_floors_no_rate(self):
        expr = "x / clamp_min(kube_field, scalar(sum(rate(y[5m]))))"
        self.assertEqual(gate.floored_divisors(expr), [])

    def test_a_floor_that_divides_nothing_is_left_alone(self):
        self.assertEqual(gate.floored_divisors(f"clamp_min(1 - (x / ({RATE} > 0)), 0)"), [])

    def test_quoted_text_cannot_open_or_close_anything(self):
        # A bracket inside a label value does not end the floor's argument.
        self.assertEqual(len(gate.floored_divisors('x / clamp_min(y{l=")"}[5m], 0.001)')), 1)
        # A division written inside a label value divides nothing.
        self.assertEqual(gate.floored_divisors('x{l="/ clamp_min(y[5m], 1)"} / z'), [])
        self.assertEqual(gate.floored_divisors(f'x{{path=~"/a(b"}} / ({RATE} > 0)'), [])

    def test_a_divisor_cut_off_by_the_end_of_the_expression(self):
        for expr, found in (
            ("x /", []),
            ("x / clamp_min", []),
            ("x / clamp_min(y[5m]", ["clamp_min(y[5m]"]),
            ("x / (clamp_min(y[5m], 1)", ["clamp_min(y[5m], 1)"]),
        ):
            with self.subTest(expr=expr):
                self.assertEqual(gate.floored_divisors(expr), found)

    def test_a_first_argument_without_a_comma_is_the_whole_call(self):
        self.assertEqual(len(gate.floored_divisors("x / clamp_min(y[5m])")), 1)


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
        self.assertEqual(found[2].where, "dashboards/hub GrafanaDashboard/b")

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
        self.assertEqual(list(gate.walk(node)), ["x", "y"])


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

    def test_roots_rendering_no_expression_stop_the_gate(self):
        code, out = self.run_over([{"kind": "ConfigMap"}])
        self.assertEqual(code, gate.gatelib.CANNOT_RUN, out)
        self.assertIn("renders a PromQL expression this gate reads", out)


class TheShippedTree(unittest.TestCase):
    def test_no_ratio_in_the_catalog_divides_by_a_floored_rate(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = gate.main()
        self.assertEqual(code, 0, out.getvalue())


if __name__ == "__main__":
    unittest.main()
