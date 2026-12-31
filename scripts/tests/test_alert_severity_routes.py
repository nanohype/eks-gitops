"""Unit tests for the alert-routing gate.

The gate's own failure mode is a FALSE PASS: reporting a rule as routed when
nothing delivers it. That failure is silent in the one moment it matters,
because an alert reaching nobody looks exactly like an alert that has not
fired — so these concentrate on the cases where a route looks present and is
not.

The keys the gate routes on come from the policy, so the fixtures vary the
POLICY as well as the rules. A gate that read a hardcoded `severity` would pass
every case here that uses that key and none of the ones that do not, which is
what separates deriving the keys from listing them.
"""

from __future__ import annotations

import ast
import contextlib
import io
import pathlib
import shutil
import tempfile
import unittest
from unittest import mock

import yaml
from gateloader import load

gate = load("check-alert-severity-routes")
roots = load("dashboard_roots")

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent

# The gate renders the kustomization to learn what a cluster receives, so the
# planted fixtures are rendered too rather than compared against a stub. The
# job running these installs it; a checkout without it skips rather than
# aborting the runner on the gate's exit-2 refusal.
HAS_KUSTOMIZE = shutil.which("kustomize") is not None


BOARD = {
    "apiVersion": "grafana.integreatly.org/v1beta1",
    "kind": "GrafanaDashboard",
    "metadata": {"name": "board"},
}


def rule_group(name, *rules):
    return {
        "apiVersion": "grafana.integreatly.org/v1beta1",
        "kind": "GrafanaAlertRuleGroup",
        "metadata": {"name": name},
        "spec": {"rules": [{"title": t, "labels": labels} for t, labels in rules]},
    }


def contact_point(name):
    return {
        "apiVersion": "grafana.integreatly.org/v1beta1",
        "kind": "GrafanaContactPoint",
        "metadata": {"name": name},
        "spec": {"name": name, "receivers": []},
    }


def policy(route, name="routes"):
    """`name` is a parameter because the render rejects two objects sharing one:
    the two-policy case has to plant two distinct resources to reach the gate."""
    return {
        "apiVersion": "grafana.integreatly.org/v1beta1",
        "kind": "GrafanaNotificationPolicy",
        "metadata": {"name": name},
        "spec": {"route": route},
    }


def exact(key, value):
    return [key, "=", value]


def runs_kustomize_build(source: str) -> bool:
    """Whether the gate's source runs `kustomize build` through gatelib.run.

    Read from the syntax tree, so the formatter's wrapping of the call cannot
    make the answer change.
    """
    for node in ast.walk(ast.parse(source)):
        if (
            isinstance(node, ast.Call)
            and ast.unparse(node.func) == "gatelib.run"
            and node.args
            and isinstance(node.args[0], ast.List)
            and [ast.unparse(e) for e in node.args[0].elts[:2]] == ["'kustomize'", "'build'"]
        ):
            return True
    return False


FULL = {"observability/tier": "full"}
HUB = {"observability/tier": "full", "environment": "hub"}


def plant(root: pathlib.Path, name: str, docs, unshipped=()) -> pathlib.Path:
    """A kustomize root under `root`/dashboards holding `docs` in its alerting
    directory, with every one but `unshipped` in its `resources`."""
    base = root / "dashboards" / name
    alerting = base / "alerting"
    alerting.mkdir(parents=True)
    resources = []
    for i, doc in enumerate(docs):
        file = f"{i:02d}-{doc['kind']}.yaml"
        (alerting / file).write_text(yaml.safe_dump(doc))
        if doc not in unshipped:
            resources.append(f"  - alerting/{file}")
    (base / "kustomization.yaml").write_text(
        "apiVersion: kustomize.config.k8s.io/v1beta1\n"
        "kind: Kustomization\nresources:\n" + "\n".join(resources) + "\n"
    )
    return base


def run_over(root: pathlib.Path, delivered: list) -> tuple[int, str]:
    """main() with `delivered` as the roots the ApplicationSet delivers."""
    with (
        mock.patch.object(roots, "roots", return_value=delivered),
        mock.patch.object(roots, "ROOT", root),
        mock.patch.object(gate, "ROOT", root),
        contextlib.redirect_stdout(io.StringIO()) as out,
    ):
        rc = gate.main()
    return rc, out.getvalue()


class PlantedAlerting:
    """An alerting directory planted for main(), and a catalog that routes."""

    def verdict(self, *docs, unshipped=()):
        """main() over a planted tree, rendered the way the real one is.

        `unshipped` names documents to write to the alerting directory and
        leave out of the kustomization's `resources`, which is what a routing
        tree that stops being delivered looks like from disk.
        """
        root = pathlib.Path(tempfile.mkdtemp())
        base = plant(root, "base", docs, unshipped)
        return run_over(root, [roots.Root(base, FULL)])

    ROUTED = policy(
        {
            "receiver": "low",
            "routes": [
                {"receiver": "urgent", "object_matchers": [exact("severity", "page")]},
                {"receiver": "low", "object_matchers": [exact("severity", "ticket")]},
            ],
        }
    )

    def healthy(self):
        return (
            self.ROUTED,
            contact_point("urgent"),
            contact_point("low"),
            rule_group(
                "g", ("Paging", {"severity": "page"}), ("Ticketing", {"severity": "ticket"})
            ),
        )


@unittest.skipUnless(HAS_KUSTOMIZE, "kustomize is not on PATH")
class TheVerdict(PlantedAlerting, unittest.TestCase):
    """main() over a planted alerting directory."""

    def test_a_routed_catalog_passes(self):
        """The control. Without it every case below could be failing for a
        reason the case did not plant."""
        rc, out = self.verdict(*self.healthy())
        self.assertEqual(rc, 0, out)

    def test_a_severity_no_route_matches_is_reported(self):
        """The defect, exactly: the rule parses, evaluates and changes state,
        and its label selects no route."""
        rc, out = self.verdict(
            self.ROUTED,
            contact_point("urgent"),
            contact_point("low"),
            rule_group("g", ("Loud", {"severity": "critical"})),
        )
        self.assertEqual(rc, 1)
        self.assertIn("severity=critical", out)
        self.assertIn("root receiver", out)

    def test_a_rule_missing_a_routed_key_is_reported(self):
        """Same bucket by a different path: no label at all takes the root
        route as surely as an unrouted value does."""
        rc, out = self.verdict(
            self.ROUTED,
            contact_point("urgent"),
            contact_point("low"),
            rule_group("g", ("Silent", {"service": "portal"})),
        )
        self.assertEqual(rc, 1)
        self.assertIn("carries no 'severity' label", out)

    def test_no_policy_at_all_is_reported(self):
        """The state this gate was written against — every rule delivered by the
        workspace default policy and its empty default contact point."""
        rc, out = self.verdict(rule_group("g", ("Paging", {"severity": "page"})))
        self.assertEqual(rc, 1)
        self.assertIn("delivered by no GrafanaNotificationPolicy", out)

    def test_two_policies_are_reported(self):
        """Grafana keeps one tree per instance, so a second is not additional
        routing — it is whichever reconciled last."""
        rc, out = self.verdict(
            self.ROUTED,
            policy({"receiver": "low"}, "second"),
            contact_point("low"),
            rule_group("g", ("Paging", {"severity": "page"})),
        )
        self.assertEqual(rc, 1)
        self.assertIn("2 GrafanaNotificationPolicy", out)

    def test_a_policy_matching_on_nothing_is_reported(self):
        """A tree with no matcher routes everything to the root, so the
        severities the rules carry decide nothing."""
        rc, out = self.verdict(
            policy({"receiver": "low"}),
            contact_point("low"),
            rule_group("g", ("Paging", {"severity": "page"})),
        )
        self.assertEqual(rc, 1)
        self.assertIn("matches on no label at all", out)

    def through(self, route):
        """main() over the healthy catalog with its ticket route replaced."""
        _, *rest = self.healthy()
        paging = {"receiver": "urgent", "object_matchers": [exact("severity", "page")]}
        return self.verdict(policy({"receiver": "low", "routes": [paging, route]}), *rest)

    def test_a_route_written_with_matchers_is_reported(self):
        """The CRD takes it, it renders, and Grafana refuses the whole tree over
        it, the routes it could read with the rest."""
        written = [{"name": "severity", "value": "ticket", "isEqual": True, "isRegex": False}]
        rc, out = self.through({"receiver": "low", "matchers": written})
        self.assertEqual(rc, 1, out)
        self.assertIn("applies none of it", out)
        self.assertIn("the route to 'low' is written with `matchers`", out)
        self.assertNotIn("the route to 'urgent'", out)

    def test_matchers_beside_object_matchers_is_reported(self):
        """The readable half does not save it: the tree is refused whole."""
        rc, out = self.through(
            {"receiver": "low", "object_matchers": [exact("severity", "ticket")], "matchers": []}
        )
        self.assertEqual(rc, 1, out)
        self.assertIn("the route to 'low' is written with `matchers`", out)

    def test_a_matcher_grafana_does_not_read_is_reported(self):
        for entry in (
            ["severity", "ticket"],
            ["severity", "==", "ticket"],
            ["severity", "=", 3],
            'severity="ticket"',
        ):
            with self.subTest(entry=entry):
                rc, out = self.through({"receiver": "low", "object_matchers": [entry]})
                self.assertEqual(rc, 1, out)
                self.assertIn("applies none of it", out)
                self.assertIn(f"the route to 'low' matches on {entry!r}", out)

    def test_a_matcher_refused_below_the_first_level_is_reported(self):
        nested = {"receiver": "low", "matchers": []}
        rc, out = self.through(
            {
                "receiver": "low",
                "object_matchers": [exact("severity", "ticket")],
                "routes": [nested],
            }
        )
        self.assertEqual(rc, 1, out)
        self.assertIn("over 1 matcher(s)", out)

    def test_a_route_to_an_undeclared_receiver_is_reported(self):
        rc, out = self.verdict(
            self.ROUTED,
            contact_point("low"),
            rule_group(
                "g", ("Paging", {"severity": "page"}), ("Ticketing", {"severity": "ticket"})
            ),
        )
        self.assertEqual(rc, 1)
        self.assertIn("receiver 'urgent'", out)
        self.assertIn("nowhere to deliver", out)

    def test_a_contact_point_no_route_names_is_reported(self):
        """The direction that rots. A destination nothing reaches is a
        declaration nobody re-reads, and it widens the same way an unused
        exemption does."""
        rc, out = self.verdict(
            self.ROUTED,
            contact_point("urgent"),
            contact_point("low"),
            contact_point("orphan"),
            rule_group(
                "g", ("Paging", {"severity": "page"}), ("Ticketing", {"severity": "ticket"})
            ),
        )
        self.assertEqual(rc, 1)
        self.assertIn("'orphan'", out)

    def test_no_rule_group_at_all_cannot_run(self):
        """Exit 2. A directory with no rules is a gate that examined nothing,
        which reports the same as a catalog whose rules are all routed."""
        rc, out = self.verdict(self.ROUTED, contact_point("urgent"), contact_point("low"))
        self.assertEqual(rc, gate.gatelib.CANNOT_RUN)
        self.assertIn("examined no rule", out)

    def test_a_missing_directory_cannot_run(self):
        gone = pathlib.Path(tempfile.mkdtemp()) / "gone"
        with self.assertRaises(SystemExit) as caught, contextlib.redirect_stdout(io.StringIO()):
            gate.documents(gone)
        self.assertEqual(caught.exception.code, gate.gatelib.CANNOT_RUN)

    def test_no_root_with_an_alerting_directory_cannot_run(self):
        """Exit 2. Every root the ApplicationSet delivers holds boards and no
        rules, which is a gate with nothing to examine."""
        root = pathlib.Path(tempfile.mkdtemp())
        rc, out = run_over(root, [roots.Root(root / "dashboards" / "base", FULL)])
        self.assertEqual(rc, gate.gatelib.CANNOT_RUN)
        self.assertIn("keeps an alerting directory", out)


@unittest.skipUnless(HAS_KUSTOMIZE, "kustomize is not on PATH")
class WhereEachRootLands(PlantedAlerting, unittest.TestCase):
    """The roots do not all land on the same clusters. A rule is matched against
    the routing tree on the cluster it is on, so the tree has to be there."""

    def split(self, base_docs, hub_docs):
        root = pathlib.Path(tempfile.mkdtemp())
        base = plant(root, "base", base_docs)
        hub = plant(root, "hub", hub_docs)
        return run_over(root, [roots.Root(base, FULL), roots.Root(hub, HUB)])

    def test_rules_where_the_tree_lands_pass(self):
        """The control: the tree on every full-tier cluster, rules on the hub."""
        healthy = self.healthy()
        rc, out = self.split(healthy[:3], healthy[3:])
        self.assertEqual(rc, 0, out)
        self.assertIn("rendered by dashboards/base, dashboards/hub", out)

    def test_rules_where_the_tree_does_not_land_are_reported(self):
        healthy = self.healthy()
        rc, out = self.split(healthy[3:], healthy[:3])
        self.assertEqual(rc, 1, out)
        self.assertIn(
            "dashboards/base delivers rule groups where observability/tier=full, and the "
            "GrafanaNotificationPolicy comes from dashboards/hub, which lands only where "
            "environment=hub, observability/tier=full",
            out,
        )

    def test_a_contact_point_where_the_tree_does_not_reach_is_reported(self):
        healthy = self.healthy()
        rc, out = self.split((healthy[0], healthy[2], healthy[3]), (healthy[1],))
        self.assertEqual(rc, 1, out)
        self.assertIn("declares the contact point 'urgent' in dashboards/hub", out)
        self.assertIn("that route delivers nothing", out)


@unittest.skipUnless(HAS_KUSTOMIZE, "kustomize is not on PATH")
class WhatShipsDecides(PlantedAlerting, unittest.TestCase):
    """The routing this gate reads has to be routing a cluster receives.

    `resources` is an explicit list, so every object here can stop being
    delivered without moving, being edited, or failing to render. The files
    then describe complete delivery and the cluster holds rule groups labelled
    for a pager with nothing to match them against — a green gate over the
    exact state it exists to refuse.
    """

    def test_a_routing_tree_left_out_of_the_kustomization_is_reported(self):
        docs = self.healthy()
        rc, out = self.verdict(*docs, unshipped=(self.ROUTED,))
        self.assertEqual(rc, 1, out)
        self.assertIn("GrafanaNotificationPolicy/routes", out)
        self.assertIn("does not render it", out)

    def test_a_contact_point_left_out_of_the_kustomization_is_reported(self):
        docs = self.healthy()
        rc, out = self.verdict(*docs, unshipped=(contact_point("urgent"),))
        self.assertEqual(rc, 1, out)
        self.assertIn("GrafanaContactPoint/urgent", out)

    def test_a_rule_group_left_out_of_the_kustomization_is_reported(self):
        """Not only the delivery objects. A rule group nothing renders is a
        promise this gate certified and no cluster carries."""
        docs = self.healthy()
        rc, out = self.verdict(*docs, unshipped=(docs[3],))
        self.assertEqual(rc, 1, out)
        self.assertIn("GrafanaAlertRuleGroup/g", out)

    def test_the_finding_names_the_file(self):
        """Eight files of near-identical shape; a verdict that does not name one
        is a verdict nobody can act on."""
        rc, out = self.verdict(*self.healthy(), unshipped=(self.ROUTED,))
        self.assertEqual(rc, 1, out)
        self.assertIn("GrafanaNotificationPolicy.yaml:", out)

    def test_an_alerting_object_rendered_from_outside_the_directory_is_reported(self):
        """The other direction, and the one that decides which tree Grafana
        obeys: a second notification policy the gate never opened still
        reconciles, and whichever lands last wins."""
        root = pathlib.Path(tempfile.mkdtemp())
        base = root / "dashboards" / "base"
        alerting = base / "alerting"
        alerting.mkdir(parents=True)
        resources = []
        for i, doc in enumerate(self.healthy()):
            name = f"{i:02d}-{doc['kind']}.yaml"
            (alerting / name).write_text(yaml.safe_dump(doc))
            resources.append(f"  - alerting/{name}")
        (base / "elsewhere.yaml").write_text(
            yaml.safe_dump(policy({"receiver": "low"}, "second-tree"))
        )
        resources.append("  - elsewhere.yaml")
        (base / "kustomization.yaml").write_text(
            "apiVersion: kustomize.config.k8s.io/v1beta1\n"
            "kind: Kustomization\nresources:\n" + "\n".join(resources) + "\n"
        )
        rc, out = run_over(root, [roots.Root(base, FULL)])
        self.assertEqual(rc, 1, out)
        self.assertIn("GrafanaNotificationPolicy/second-tree", out)

    def beside(self, *docs):
        """main() over a routed base and a second root with no alerting
        directory, which renders `docs`."""
        root = pathlib.Path(tempfile.mkdtemp())
        base = plant(root, "base", self.healthy())
        boards = root / "dashboards" / "boards"
        boards.mkdir()
        (boards / "objects.yaml").write_text(yaml.safe_dump_all(docs))
        (boards / "kustomization.yaml").write_text(
            "apiVersion: kustomize.config.k8s.io/v1beta1\n"
            "kind: Kustomization\nresources:\n  - objects.yaml\n"
        )
        return run_over(root, [roots.Root(base, FULL), roots.Root(boards, FULL)])

    def test_a_root_of_boards_only_passes(self):
        """The control for the case below it."""
        rc, out = self.beside(BOARD)
        self.assertEqual(rc, 0, out)
        self.assertIn("rendered by dashboards/base, each root", out)
        self.assertIn("none by the other 1 root(s)", out)

    def test_a_rule_group_in_a_root_with_no_alerting_directory_is_reported(self):
        """One listed beside a root's boards is delivered like any other, and no
        alert gate looks for it there."""
        rc, out = self.beside(BOARD, rule_group("stray", ("Stray", {"severity": "typo"})))
        self.assertEqual(rc, 1, out)
        self.assertIn(
            "dashboards/boards renders GrafanaAlertRuleGroup/stray and no file under "
            "dashboards/boards/alerting declares it",
            out,
        )

    def test_a_render_that_fails_cannot_run(self):
        """Exit 2. A kustomization that does not build says nothing about what
        a cluster receives, and the files on disk say nothing about it either."""
        root = pathlib.Path(tempfile.mkdtemp())
        base = root / "dashboards" / "base"
        base.mkdir(parents=True)
        (base / "kustomization.yaml").write_text(
            "apiVersion: kustomize.config.k8s.io/v1beta1\n"
            "kind: Kustomization\nresources:\n  - alerting/gone.yaml\n"
        )
        with (
            self.assertRaises(SystemExit) as caught,
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            gate.shipped(base)
        self.assertEqual(caught.exception.code, gate.gatelib.CANNOT_RUN)
        self.assertIn("could not be read", out.getvalue())

    def test_the_render_is_read_rather_than_the_directory_listed_again(self):
        """The gate would pass every case above by globbing the same directory
        twice. What separates the two readings is that one shells out."""
        source = (ROOT / "scripts" / "check-alert-severity-routes.py").read_text()
        self.assertTrue(
            runs_kustomize_build(source), "the gate reads its corpus from a kustomize build"
        )


class TheShippedRootIsTheOneDelivered(unittest.TestCase):
    """Over the tree: every root the gate renders is a root an ApplicationSet
    hands ArgoCD. A gate rendering a root nothing delivers reports on a tree no
    cluster has. Read here without dashboard_roots, so a fault in how that
    expands an ApplicationSet does not certify itself."""

    def test_an_applicationset_delivers_every_rendered_root(self):
        wanted = [str(r.path.relative_to(ROOT)) for r in roots.roots()]
        self.assertIn("dashboards/base", wanted)
        delivered = set()
        for path in sorted((ROOT / "applicationsets").rglob("*.y*ml")):
            doc = yaml.safe_load(path.read_text())
            if not isinstance(doc, dict) or doc.get("kind") != "ApplicationSet":
                continue
            spec = doc.get("spec") or {}
            template = ((spec.get("template") or {}).get("spec") or {}).get("source") or {}
            source_path = template.get("path")
            if not isinstance(source_path, str):
                continue
            for el in gate.gatelib.list_elements(doc):
                if el.get("path"):
                    delivered.add(source_path.replace("{{ .path }}", str(el["path"])).strip("/"))
        for want in wanted:
            self.assertIn(
                want,
                delivered,
                f"{want} is a root this gate renders and no ApplicationSet "
                f"delivers it, so the gate is asserting over a tree that "
                f"reaches no cluster",
            )


class TheKeysComeFromThePolicy(unittest.TestCase):
    """Not from a list here, so a routing decision added later is covered."""

    def test_a_key_other_than_severity_is_required_of_every_rule(self):
        keys = gate.routing_keys(
            {
                "receiver": "r",
                "routes": [{"receiver": "r", "object_matchers": [exact("team", "platform")]}],
            }
        )
        self.assertEqual(keys, {"team"})

    def test_every_key_the_tree_matches_on_is_collected(self):
        keys = gate.routing_keys(
            {
                "receiver": "r",
                "routes": [
                    {"receiver": "a", "object_matchers": [exact("severity", "page")]},
                    {
                        "receiver": "b",
                        "object_matchers": [exact("team", "platform")],
                        "routes": [
                            {"receiver": "c", "object_matchers": [exact("region", "us-west-2")]}
                        ],
                    },
                ],
            }
        )
        self.assertEqual(keys, {"severity", "team", "region"})

    def test_a_nested_route_is_a_delivery_decision_too(self):
        """`routes` nests, and a child route delivers as much as a top-level
        one — walking only the first level reports a nested destination as
        absent."""
        root = {
            "receiver": "r",
            "routes": [
                {
                    "receiver": "a",
                    "object_matchers": [exact("severity", "page")],
                    "routes": [
                        {"receiver": "deep", "object_matchers": [exact("severity", "urgent")]}
                    ],
                }
            ],
        }
        self.assertEqual(len(list(gate.routes_of(root))), 3)
        self.assertIn("deep", {n.get("receiver") for n in gate.routes_of(root)})

    def test_a_regex_matcher_routes_its_key_but_vouches_for_no_value(self):
        """Deciding which values a pattern admits means running the pattern, and
        a gate reporting a value as routed because it looked like it might match
        would be asserting the thing it exists to check."""
        node = {"receiver": "r", "object_matchers": [["severity", "=~", "page|ticket"]]}
        self.assertEqual(gate.routing_keys(node), {"severity"})
        self.assertEqual(gate.matcher_pairs(node), [])

    def test_a_negated_matcher_decides_and_vouches_for_nothing(self):
        """`service != falco` on the page's route takes Falco's pages off it, so
        a tree that negates a label fails on every rule carrying it."""
        for operator in ("!=", "!~"):
            with self.subTest(operator=operator):
                node = {"receiver": "r", "object_matchers": [["service", operator, "falco"]]}
                self.assertEqual(gate.refused_matchers(node), [])
                self.assertEqual(gate.routing_keys(node), {"service"})
                self.assertEqual(gate.matcher_pairs(node), [])


class TheShippedCatalogRoutes(unittest.TestCase):
    """Over the tree, so a rule added with a new severity fails here."""

    def test_every_severity_the_rules_use_is_routed(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(gate.main(), 0)

    def test_the_rules_carry_at_least_two_severities(self):
        """A catalog using one severity would pass a gate that routed only that
        one, so the corpus this runs over is asserted rather than assumed."""
        # Read as main() reads them: a root holding boards alone keeps no
        # alerting directory, and the gate does not ask it for one.
        held = [r for r in roots.roots() if r.alerting.is_dir()]
        docs = [doc for r in held for doc in gate.documents(r.alerting)]
        severities = {
            str(labels.get("severity"))
            for _, d in docs
            if d.get("kind") == gate.RULE_GROUP
            for _, labels in gate.rule_labels(d)
        }
        self.assertGreaterEqual(len(severities), 2, severities)

    def test_every_declared_contact_point_takes_its_secret_from_a_reference(self):
        """A credential in git is the other way to make a route resolve, and it
        is not one this catalog takes."""
        held = [r for r in roots.roots() if r.alerting.is_dir()]
        for path, doc in (doc for r in held for doc in gate.documents(r.alerting)):
            if doc.get("kind") != gate.CONTACT_POINT:
                continue
            for receiver in (doc.get("spec") or {}).get("receivers") or []:
                with self.subTest(contact_point=path.name, type=receiver.get("type")):
                    self.assertTrue(
                        receiver.get("valuesFrom"),
                        "this receiver carries no valuesFrom, so whatever "
                        "it authenticates with is committed here",
                    )


if __name__ == "__main__":
    unittest.main()
