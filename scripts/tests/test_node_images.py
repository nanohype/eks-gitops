"""Unit tests for the node-image gate.

An EC2NodeClass that selects an unpinned image moves every environment's nodes
on the day AWS publishes one; two releases in one environment cannot be promoted
as one; and a later environment running a newer release than the one before it
breaks the promotion order. Each verdict is held here against renders built in the test.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from typing import Any
from unittest import mock

from gateloader import load

ni = load("check-node-images")


def rendering(source: str, env: str, manifest: str, ok: bool = True, message: str = "rendered"):
    return ni.rd.Rendering(source, env, f"x {source}", lambda: (ok, message, manifest))


def nodeclass(name: str, alias: str = "bottlerocket@v1.71.0") -> str:
    return (
        f"kind: EC2NodeClass\nmetadata: {{name: {name}}}\n"
        f"spec: {{amiSelectorTerms: [{{alias: '{alias}'}}]}}\n"
    )


def placed(env: str, name: str, terms: Any) -> Any:
    return ni.NodeClass(env, name, "s", terms)


def pinned(env: str, name: str = "default", version: str = "v1.71.0") -> Any:
    return placed(env, name, [{"alias": f"bottlerocket@{version}"}])


def fleet(**versions: str) -> list[Any]:
    """One pinned class in each environment named, at the version given."""
    return [pinned(env, version=v) for env, v in versions.items()]


def quiet(fn, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = fn(*args)
    return result, out.getvalue(), err.getvalue()


class Release(unittest.TestCase):
    """The one term form a release is pinned in: an alias naming a Bottlerocket release."""

    def test_an_alias_naming_a_release(self):
        self.assertEqual(ni.release([{"alias": "bottlerocket@v1.71.0"}]), (1, 71, 0))

    def test_terms_that_pin_no_release(self):
        cases: list[Any] = [
            None,
            "bottlerocket@v1.71.0",
            [],
            [{"alias": "bottlerocket@v1.71.0"}, {"alias": "bottlerocket@v1.70.0"}],
            ["bottlerocket@v1.71.0"],
            [{"alias": "bottlerocket@v1.71.0", "tags": {"a": "b"}}],
            [{"id": "ami-0123456789abcdef0"}],
            [{"alias": "bottlerocket@latest"}],
            [{"alias": "bottlerocket@1.71.0"}],
            [{"alias": "al2023@v20261201"}],
        ]
        for terms in cases:
            with self.subTest(terms=terms):
                self.assertIsNone(ni.release(terms))

    def test_a_release_is_named_as_its_tag(self):
        self.assertEqual(ni.named((1, 71, 0)), "v1.71.0")


class Collecting(unittest.TestCase):
    def test_a_render_that_fails_is_reported(self):
        classes, failures = ni.collect(
            [rendering("a", "development", "", ok=False, message="boom")]
        )
        self.assertEqual(classes, [])
        self.assertEqual(failures, ["x a (development) did not render: boom"])

    def test_each_class_lands_in_its_environment(self):
        manifest = nodeclass("default") + "---\nkind: NodePool\nmetadata: {name: default}\n"
        classes, failures = ni.collect([rendering("k", "staging", manifest)])
        self.assertEqual(failures, [])
        self.assertEqual(
            classes,
            [ni.NodeClass("staging", "default", "k", [{"alias": "bottlerocket@v1.71.0"}])],
        )

    def test_a_source_with_no_overlay_lands_in_every_environment(self):
        classes, _ = ni.collect(
            [
                rendering("a", "development", "kind: ConfigMap\n"),
                rendering("b", "production", "kind: ConfigMap\n"),
                rendering("c", ni.rd.EVERY_ENVIRONMENT, nodeclass("shared")),
            ]
        )
        self.assertEqual(
            [(c.env, c.name) for c in classes],
            [("development", "shared"), ("production", "shared")],
        )

    def test_a_class_with_no_name_or_spec_is_read_as_such(self):
        classes, _ = ni.collect([rendering("k", "staging", "kind: EC2NodeClass\n")])
        self.assertEqual(classes, [ni.NodeClass("staging", "?", "k", None)])
        self.assertEqual(str(classes[0]), "EC2NodeClass ? (k)")


class Problems(unittest.TestCase):
    def test_a_fleet_in_promotion_order_holds(self):
        for versions in (
            {"development": "v1.71.0", "staging": "v1.71.0", "production": "v1.71.0"},
            {"development": "v1.72.0", "staging": "v1.71.0", "production": "v1.70.1"},
        ):
            with self.subTest(versions=versions):
                self.assertEqual(ni.problems(fleet(**versions)), [])

    def test_an_unpinned_class_is_reported(self):
        classes = [
            *fleet(staging="v1.71.0", production="v1.71.0"),
            placed("development", "default", [{"alias": "bottlerocket@latest"}]),
        ]
        [problem] = ni.problems(classes)
        self.assertIn("development: EC2NodeClass default (s) selects its image by", problem)
        self.assertIn("bottlerocket@latest", problem)
        self.assertIn("not by one alias naming a Bottlerocket release", problem)

    def test_a_later_environment_ahead_of_an_earlier_one_is_reported(self):
        for versions, later, earlier in (
            (
                {"development": "v1.71.0", "staging": "v1.72.0", "production": "v1.71.0"},
                "staging",
                "development",
            ),
            (
                {"development": "v1.72.0", "staging": "v1.71.0", "production": "v1.71.1"},
                "production",
                "staging",
            ),
        ):
            with self.subTest(versions=versions):
                [problem] = ni.problems(fleet(**versions))
                self.assertIn(
                    f"{later} runs Bottlerocket {versions[later]}, ahead of {earlier}'s", problem
                )
                self.assertIn(
                    f"so {later} waits until {earlier} runs {versions[later]} or newer", problem
                )

    def test_two_releases_in_one_environment_are_reported(self):
        classes = [
            *fleet(development="v1.71.0", staging="v1.71.0"),
            pinned("production", "default", "v1.71.0"),
            pinned("production", "druid", "v1.70.0"),
        ]
        [problem] = ni.problems(classes)
        self.assertIn("production runs more than one Bottlerocket release", problem)
        self.assertIn("v1.70.0 for druid; v1.71.0 for default", problem)

    def test_an_environment_outside_the_order_is_reported(self):
        classes = [
            *fleet(development="v1.71.0", staging="v1.71.0", production="v1.71.0"),
            pinned("hub"),
        ]
        [problem] = ni.problems(classes)
        self.assertIn(
            "hub renders an EC2NodeClass but has no place in the promotion order", problem
        )

    def test_an_environment_in_the_order_rendering_none_is_reported(self):
        [problem] = ni.problems(fleet(development="v1.71.0", production="v1.71.0"))
        self.assertIn("staging renders no EC2NodeClass", problem)

    def test_an_environment_whose_classes_are_all_unpinned_is_not_read_as_missing(self):
        classes = [
            *fleet(development="v1.71.0", production="v1.71.0"),
            placed("staging", "default", None),
        ]
        [problem] = ni.problems(classes)
        self.assertIn("staging: EC2NodeClass default (s) selects its image by None", problem)


class Check(unittest.TestCase):
    def run_check(self, *renderings):
        return quiet(ni.check, lambda: list(renderings))

    def every(self, alias: str = "bottlerocket@v1.71.0", **over: str):
        return [
            rendering("k", env, nodeclass("default", over.get(env, alias))) for env in ni.PROMOTION
        ]

    def test_a_render_that_fails(self):
        code, out, _ = self.run_check(rendering("a", "development", "", ok=False, message="boom"))
        self.assertEqual(code, ni.gatelib.CANNOT_RUN)
        self.assertIn("did not render", out)

    def test_renders_holding_no_class(self):
        code, out, _ = self.run_check(rendering("a", "development", "kind: ConfigMap\n"))
        self.assertEqual(code, ni.gatelib.CANNOT_RUN)
        self.assertIn("held no EC2NodeClass", out)

    def test_a_clean_fleet(self):
        code, out, err = self.run_check(*self.every())
        self.assertEqual((code, err), (0, ""))
        self.assertIn("  development: v1.71.0 (default)", out)
        self.assertIn(
            "Every one of the 3 boots a pinned Bottlerocket release, one per environment, "
            "ordered development >= staging >= production.",
            out,
        )

    def test_an_unpinned_environment(self):
        code, out, err = self.run_check(*self.every(development="bottlerocket@latest"))
        self.assertEqual(code, 1)
        self.assertIn("  development: no pinned release (default)", out)
        self.assertIn("1 node image problem(s)", err)

    def test_main_checks_every_rendering(self):
        with mock.patch.object(ni, "check", return_value=0) as check:
            self.assertEqual(ni.main([]), 0)
        check.assert_called_once_with(ni.rd.renderings)


if __name__ == "__main__":
    unittest.main()
