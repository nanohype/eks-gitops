"""Unit tests for scripts/check-dashboard-placement.py.

The gate holds each board and alert rule group to the systems it names: its
root lands only where every one of them runs, and on every full-tier cluster
running them all. These hold how it names and places each Application, what it
reads out of a root's render, each verdict it can reach for one object, for one
root and for two, the records it fails once nothing uses them, and the run,
whole, over trees and records written for each case and over the shipped ones.
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import re
import tempfile
import unittest
from unittest import mock

import yaml
from gateloader import load

gate = load("check-dashboard-placement")
roots = gate.dashboard_roots

FULL = {"observability/tier": "full"}
NOT_HUB = roots.Requirement("environment", "NotIn", ("hub",))
ANYWHERE = roots.Selector()
SPOKES = roots.Selector({}, (NOT_HUB,))


def root(name: str, labels: dict[str, str] | None = None, *expressions) -> object:
    return roots.Root(roots.ROOT / "dashboards" / name, labels or {}, tuple(expressions))


BASE = root("base", FULL)
SPOKES_ROOT = root("spokes", FULL, NOT_HUB)
HUB_ROOT = root("hub", {**FULL, "environment": "hub"})

# Records of the cases' own, so one added to the gate's moves nothing here:
# a system only something outside the catalog runs, and one that an Application
# runs on the spokes as well.
EXTERNAL = {
    "cni": gate.External({"environment": "hub"}, "The bootstrap installs it."),
    "portal": gate.External({"environment": "hub"}, "The fleet runs it."),
}
UNINSTALLED = {"GrafanaDashboard/orphan": gate.Uninstalled("It reads nothing.", "its removal")}


class WithRecords(unittest.TestCase):
    """A case run over the records above in place of the gate's own."""

    def setUp(self):
        for name, records in (("EXTERNAL", EXTERNAL), ("UNINSTALLED", UNINSTALLED)):
            patched = mock.patch.object(gate, name, records)
            patched.start()
            self.addCleanup(patched.stop)


def placed(selector, appset: str = "addons.yaml"):
    return [gate.Placed(appset, selector)]


def held(where, systems, kind: str = "GrafanaDashboard", name: str = "board"):
    return gate.Held(where, kind, name, systems)


def board(name: str, system: str | None = None, kind: str = "GrafanaDashboard") -> dict:
    metadata: dict = {"name": name}
    if system is not None:
        metadata["annotations"] = {gate.ANNOTATION: system}
    return {"apiVersion": "grafana.integreatly.org/v1beta1", "kind": kind, "metadata": metadata}


def matrix(labels: dict[str, str], elements: list[dict], expressions: tuple = ()) -> dict:
    selector: dict = {"matchLabels": {"argocd.argoproj.io/secret-type": "cluster", **labels}}
    if expressions:
        selector["matchExpressions"] = list(expressions)
    return {
        "matrix": {
            "generators": [
                {"clusters": {"selector": selector}},
                {"list": {"elements": elements}},
            ]
        }
    }


def appset(name: str, *generators: dict) -> dict:
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "ApplicationSet",
        "metadata": {"name": "x"},
        "spec": {"generators": list(generators), "template": {"metadata": {"name": name}}},
    }


class Applications(unittest.TestCase):
    """Every Application the ApplicationSets make, named as the wave tables name
    it and placed by the generator making it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)

    def write(self, file: str, *docs) -> None:
        (self.dir / file).write_text(yaml.safe_dump_all(docs))

    def test_each_element_is_placed_by_the_generator_it_sits_in(self):
        self.write(
            "addons-security.yaml",
            appset(
                "{{ .appName }}",
                matrix(
                    {},
                    [{"appName": "falco"}, {"appName": "kyverno"}],
                    ({"key": "environment", "operator": "NotIn", "values": ["hub"]},),
                ),
                matrix(FULL, [{"appName": "loki"}]),
            ),
        )
        apps = gate.applications(self.dir)
        self.assertEqual(sorted(apps), ["falco", "kyverno", "loki"])
        self.assertEqual(apps["falco"], placed(SPOKES, "addons-security.yaml"))
        self.assertEqual(apps["loki"], placed(roots.Selector(FULL), "addons-security.yaml"))

    def test_a_generator_with_no_list_makes_one_application(self):
        self.write(
            "addons-velero.yaml",
            appset("velero", {"clusters": {"selector": {"matchLabels": FULL}}}),
        )
        self.assertEqual(
            gate.applications(self.dir),
            {"velero": placed(roots.Selector(FULL), "addons-velero.yaml")},
        )

    def test_an_application_two_applicationsets_make_is_placed_by_both(self):
        self.write(
            "a.yaml", appset("otel-gateway", {"clusters": {"selector": {"matchLabels": FULL}}})
        )
        floor = {"observability/tier": "floor"}
        self.write(
            "b.yaml", appset("otel-gateway", {"clusters": {"selector": {"matchLabels": floor}}})
        )
        self.assertEqual(
            gate.applications(self.dir)["otel-gateway"],
            placed(roots.Selector(FULL), "a.yaml") + placed(roots.Selector(floor), "b.yaml"),
        )

    def test_a_name_the_cluster_sets_is_not_read_from_the_element(self):
        # A clusters member ahead of the list sets `name`, so the template
        # reads the cluster's, and the element's names no Application.
        elements = [{"appName": "falco", "name": "mine"}]
        self.write("addons-x.yaml", appset("{{ .name }}", matrix(FULL, elements)))
        self.assertEqual(
            gate.applications(self.dir),
            {"addons-x": placed(roots.Selector(FULL), "addons-x.yaml")},
        )

    def test_what_is_not_an_applicationset_is_left_out(self):
        self.write("kustomization.yaml", {"kind": "Kustomization"}, "a string")
        self.assertEqual(gate.applications(self.dir), {})

    def test_a_selector_kubernetes_would_not_read_stops_the_gate(self):
        odd = {"key": "environment", "operator": "Near", "values": ["hub"]}
        self.write("a.yaml", appset("{{ .appName }}", matrix({}, [{"appName": "a"}], (odd,))))
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit) as raised:
            gate.applications(self.dir)
        self.assertEqual(raised.exception.code, gate.gatelib.CANNOT_RUN)


class Rendered(unittest.TestCase):
    """What a root delivers is read out of its kustomize build."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)

    def test_every_object_the_root_builds_is_read(self):
        docs = [
            board("one", "loki"),
            board("two", "loki", kind="GrafanaAlertRuleGroup"),
            {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "c"}},
        ]
        (self.dir / "all.yaml").write_text(yaml.safe_dump_all(docs))
        (self.dir / "kustomization.yaml").write_text("resources:\n  - all.yaml\n")
        got = gate.rendered(roots.Root(self.dir))
        self.assertEqual(
            sorted(gate.named(d) for d in got),
            ["ConfigMap/c", "GrafanaAlertRuleGroup/two", "GrafanaDashboard/one"],
        )

    def test_a_root_that_does_not_build_stops_the_gate(self):
        with (
            contextlib.redirect_stdout(io.StringIO()) as out,
            self.assertRaises(SystemExit) as raised,
        ):
            gate.rendered(roots.Root(self.dir))
        self.assertEqual(raised.exception.code, gate.gatelib.CANNOT_RUN)
        self.assertIn("failed, so what it delivers could not be read", out.getvalue())


class SystemsNamed(unittest.TestCase):
    def test_the_annotation_names_each_system_once_split_on_commas(self):
        self.assertEqual(gate.systems_named(board("b", "a, b,c")), ("a", "b", "c"))

    def test_an_object_without_the_annotation_names_none(self):
        self.assertIsNone(gate.systems_named(board("b")))
        self.assertIsNone(gate.systems_named({"kind": "GrafanaDashboard"}))


class Placements(WithRecords):
    HUB = placed(roots.Selector({"environment": "hub"}), "EXTERNAL")

    def test_an_application_is_placed_by_its_generators(self):
        apps = {"falco": placed(SPOKES)}
        self.assertEqual(gate.placements("falco", apps), placed(SPOKES))

    def test_a_system_installed_elsewhere_is_placed_by_its_record(self):
        self.assertEqual(gate.placements("portal", {}), self.HUB)

    def test_a_system_installed_here_and_elsewhere_is_placed_by_both(self):
        apps = {"cni": placed(SPOKES)}
        self.assertEqual(gate.placements("cni", apps), placed(SPOKES) + self.HUB)
        self.assertEqual(apps, {"cni": placed(SPOKES)})

    def test_a_system_nothing_places_has_no_placement(self):
        self.assertEqual(gate.placements("nothing", {}), [])


class Problems(WithRecords):
    """Each verdict one object can reach."""

    APPS = {
        "falco": placed(SPOKES),
        "cni": placed(SPOKES),
        "loki": placed(roots.Selector(FULL)),
        "cert-manager": placed(ANYWHERE),
        "kube-state-metrics": placed(roots.Selector(FULL)),
    }

    def problems(self, item) -> list[str]:
        return gate.problems(item, BASE, self.APPS)

    def test_a_board_landing_where_its_systems_run_is_clean(self):
        self.assertEqual(self.problems(held(SPOKES_ROOT, ("falco", "kube-state-metrics"))), [])
        self.assertEqual(self.problems(held(BASE, ("loki",))), [])
        self.assertEqual(self.problems(held(BASE, ("cert-manager",))), [])

    def test_a_board_reaching_a_cluster_its_system_does_not_run_on(self):
        (found,) = self.problems(held(BASE, ("falco",), name="falco"))
        self.assertIn("dashboards/base delivers GrafanaDashboard/falco", found)
        self.assertIn("environment notin (hub) (addons.yaml)", found)

    def test_one_system_off_the_clusters_is_enough(self):
        found = self.problems(held(BASE, ("loki", "falco")))
        self.assertEqual(len(found), 1, found)
        self.assertIn("it reads falco", found[0])

    def test_a_cluster_running_its_systems_without_the_board(self):
        (found,) = self.problems(held(SPOKES_ROOT, ("loki",), name="loki"))
        self.assertIn("GrafanaDashboard/loki reads loki", found)
        self.assertIn("runs the system with no board for it", found)

    def test_a_rule_group_off_the_clusters_running_its_system_is_named_a_rule(self):
        (found,) = self.problems(held(HUB_ROOT, ("cert-manager",), kind="GrafanaAlertRuleGroup"))
        self.assertIn("runs the system with no rule for it", found)

    def test_a_system_two_generators_place_holds_where_one_of_them_reaches(self):
        apps = {
            "otel-gateway": placed(roots.Selector({"observability/tier": "floor"}))
            + placed(roots.Selector(FULL))
        }
        self.assertEqual(gate.problems(held(BASE, ("otel-gateway",)), BASE, apps), [])
        self.assertEqual(len(gate.problems(held(root("x"), ("otel-gateway",)), BASE, apps)), 1)

    def test_a_system_placed_twice_is_held_to_both_places_together(self):
        # The Application runs it on the spokes and the record on the hub, so
        # between them they reach every cluster base does and neither does alone.
        self.assertEqual(self.problems(held(BASE, ("cni",))), [])
        with mock.patch.object(gate, "EXTERNAL", {}):
            (found,) = self.problems(held(BASE, ("cni",)))
        self.assertIn("it reads cni, which runs only where environment notin (hub)", found)

    def test_a_board_missing_from_the_second_place_its_system_runs(self):
        (found,) = self.problems(held(SPOKES_ROOT, ("cni",), name="cni"))
        self.assertIn(
            "GrafanaDashboard/cni reads cni, which every full-tier cluster where "
            "environment=hub, observability/tier=full runs",
            found,
        )

    def test_a_system_nothing_places(self):
        (found,) = self.problems(held(BASE, ("nothing",)))
        self.assertIn("which names 'nothing'", found)

    def test_an_object_naming_no_system(self):
        (found,) = self.problems(held(BASE, None, name="anonymous"))
        self.assertIn("names no system in nanohype.dev/system", found)

    def test_an_object_recorded_as_reading_nothing_installed(self):
        recorded = held(BASE, None, name="orphan")
        self.assertEqual(self.problems(recorded), [])
        (found,) = self.problems(recorded._replace(systems=("loki",)))
        self.assertIn("UNINSTALLED still records", found)


class Stale(WithRecords):
    READ = (held(BASE, None, name="orphan"), held(BASE, ("cni",)), held(HUB_ROOT, ("portal",)))
    APPS = {"cni": placed(SPOKES)}

    def test_records_in_use_are_not_stale(self):
        self.assertEqual(gate.stale(self.READ, self.APPS), [])

    def test_a_board_no_root_renders(self):
        self.assertEqual(
            gate.stale(self.READ[1:], self.APPS),
            [
                "UNINSTALLED records GrafanaDashboard/orphan, and no root renders it. "
                "Delete the record."
            ],
        )

    def test_a_system_recorded_and_named_by_nothing(self):
        self.assertEqual(
            gate.stale(self.READ[:2], self.APPS),
            ["EXTERNAL records portal, and no board or rule group names it."],
        )

    def test_a_system_an_application_runs_there_already(self):
        (found,) = gate.stale(self.READ, {"cni": placed(ANYWHERE, "addons-networking.yaml")})
        self.assertEqual(
            found,
            "EXTERNAL records cni where environment=hub, and an Application already runs it "
            "there: every cluster (addons-networking.yaml). Delete the record.",
        )


class Roots(unittest.TestCase):
    """What holds a root whatever it renders."""

    def test_a_root_landing_past_base(self):
        floor = root("spokes", {}, NOT_HUB)
        self.assertEqual(gate.beyond([BASE, SPOKES_ROOT, HUB_ROOT], BASE), [])
        (found,) = gate.beyond([BASE, floor, HUB_ROOT], BASE)
        self.assertIn(
            "dashboards/spokes lands where environment notin (hub), and dashboards/base only "
            "where observability/tier=full.",
            found,
        )

    def test_an_object_two_roots_deliver_to_one_cluster(self):
        config = {"kind": "ConfigMap", "metadata": {"name": "c"}}
        for shared in (board("falco"), config):
            with self.subTest(gate.named(shared)):
                (found,) = gate.claimed_twice(
                    [
                        (BASE, [board("loki")]),
                        (SPOKES_ROOT, [shared]),
                        (root("falco", FULL), [shared]),
                    ]
                )
                self.assertIn(
                    f"dashboards/spokes and dashboards/falco both render {gate.named(shared)}, "
                    "and both land where environment notin (hub), observability/tier=full.",
                    found,
                )

    def test_one_object_in_two_roots_that_share_no_cluster(self):
        shared = board("overview")
        self.assertEqual(gate.claimed_twice([(SPOKES_ROOT, [shared]), (HUB_ROOT, [shared])]), [])


class Main(WithRecords):
    """The run, over roots and renders written for the case."""

    RENDERS = {
        BASE: [board("loki", "loki"), board("cni", "cni"), board("orphan"), {"kind": "ConfigMap"}],
        HUB_ROOT: [board("vend", "portal", kind="GrafanaAlertRuleGroup")],
    }
    APPS = {"loki": placed(roots.Selector(FULL)), "cni": placed(SPOKES)}

    def run_over(self, found_roots, renders, apps=None) -> tuple[int, str]:
        with (
            mock.patch.object(gate.gatelib, "require"),
            mock.patch.object(gate.dashboard_roots, "roots", return_value=found_roots),
            mock.patch.object(gate, "applications", return_value=apps or self.APPS),
            mock.patch.object(gate, "rendered", side_effect=lambda r: renders.get(r, [])),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            code = gate.main()
        return code, out.getvalue()

    def test_a_clean_tree_names_every_root_and_record(self):
        code, out = self.run_over([BASE, HUB_ROOT], self.RENDERS)
        self.assertEqual(code, 0, out)
        self.assertIn(
            "dashboards/base (observability/tier=full): 3 object(s), reading cni, loki", out
        )
        self.assertIn("EXTERNAL cni: runs where environment=hub. The bootstrap installs it.", out)
        self.assertIn("UNINSTALLED GrafanaDashboard/orphan: It reads nothing.", out)
        self.assertIn(
            "✓ 4 board(s) and rule group(s) in 2 roots: 3 land only where the systems they "
            "name run, and on every full-tier cluster running them, and 1 read a system "
            "nothing installs",
            out,
        )

    def test_a_root_rendering_nothing_reads_nothing(self):
        code, out = self.run_over([BASE, HUB_ROOT, SPOKES_ROOT], self.RENDERS)
        self.assertEqual(code, 0, out)
        self.assertIn(
            "dashboards/spokes (environment notin (hub), observability/tier=full): 0 object(s), reading nothing",
            out,
        )

    def test_each_kind_of_finding_fails_the_run(self):
        """One defect at a time, so a run that dropped any one check would pass
        its case."""
        spokes = root("spokes", {}, NOT_HUB)
        cases = {
            "an object off its system": (
                [BASE, HUB_ROOT],
                {**self.RENDERS, HUB_ROOT: [*self.RENDERS[HUB_ROOT], board("cni-2", "loki")]},
                "GrafanaDashboard/cni-2 reads loki",
            ),
            "a record nothing uses": (
                [BASE, HUB_ROOT],
                {**self.RENDERS, HUB_ROOT: []},
                "EXTERNAL records portal, and no board or rule group names it.",
            ),
            "a root past the full tier": (
                [BASE, HUB_ROOT, spokes],
                self.RENDERS,
                "dashboards/spokes lands where environment notin (hub), and dashboards/base",
            ),
            "one object in two roots": (
                [BASE, HUB_ROOT],
                {**self.RENDERS, HUB_ROOT: [*self.RENDERS[HUB_ROOT], {"kind": "ConfigMap"}]},
                "dashboards/base and dashboards/hub both render ConfigMap/None",
            ),
        }
        for name, (found_roots, renders, finding) in cases.items():
            with self.subTest(name):
                code, out = self.run_over(found_roots, renders)
                self.assertEqual(code, 1, out)
                self.assertIn("✗ 1 finding(s):", out)
                self.assertIn(finding, out)

    def test_no_base_root_stops_the_gate(self):
        code, out = self.run_over([HUB_ROOT], self.RENDERS)
        self.assertEqual(code, gate.gatelib.CANNOT_RUN, out)
        self.assertIn("delivers no dashboards/base", out)

    def test_roots_rendering_nothing_held_stop_the_gate(self):
        code, out = self.run_over([BASE, HUB_ROOT], {BASE: [{"kind": "ConfigMap"}]})
        self.assertEqual(code, gate.gatelib.CANNOT_RUN, out)
        self.assertIn("renders a board or an alert rule group", out)


class TheShippedTree(unittest.TestCase):
    """Over the tree: every board and rule group lands where its systems run."""

    def test_every_board_and_rule_group_in_the_tree_is_held_and_clean(self):
        """Counted out of the files, so one no kustomization lists fails here:
        it reaches no cluster, and no render the gate reads carries it."""
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = gate.main()
        self.assertEqual(code, 0, out.getvalue())
        kind = re.compile(rf"^kind: (?:{'|'.join(gate.HELD)})$", re.MULTILINE)
        files = (roots.ROOT / "dashboards").rglob("*.yaml")
        written = sum(len(kind.findall(path.read_text(encoding="utf-8"))) for path in files)
        self.assertGreater(written, 0)
        self.assertIn(
            f"✓ {written} board(s) and rule group(s) in {len(roots.roots())} roots", out.getvalue()
        )

    def test_every_system_a_board_names_is_one_the_tree_places(self):
        apps = gate.applications()
        for name in (
            "falco",
            "kyverno",
            "velero",
            "opencost",
            "loki",
            "eks-agent-platform-operator",
        ):
            with self.subTest(name):
                self.assertIn(name, apps)
        self.assertEqual(apps["velero"][0].selector.where(), "environment notin (development,hub)")


if __name__ == "__main__":
    unittest.main()
