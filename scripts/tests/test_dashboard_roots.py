"""Unit tests for scripts/dashboard_roots.py, the roots the alert gates read.

The three alert gates take every root, and where each lands, from here. So a
root this misses is a root none of them reads, and a placement this gets wrong
is one every one of their verdicts rests on. These hold the derivation against
ApplicationSets written for each case, the one shipped included, and the
reading of "reaches every cluster another root does" in both directions, for
every kind of requirement a cluster selector can make.
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import tempfile
import unittest
from unittest import mock

import yaml
from gateloader import load

roots = load("dashboard_roots")

REPO = pathlib.Path(__file__).resolve().parent.parent.parent
FULL = {"observability/tier": "full"}
HUB = {"observability/tier": "full", "environment": "hub"}
NOT_HUB = {"key": "environment", "operator": "NotIn", "values": ["hub"]}
IN_TREE = '{{ index .metadata.annotations "gitops/repo-url" }}'


def generator(labels: dict[str, str], *paths: str, expressions: tuple = ()) -> dict:
    """A matrix generator placing each of `paths` on the clusters `labels` and
    `expressions` select."""
    selector: dict = {"matchLabels": {"argocd.argoproj.io/secret-type": "cluster", **labels}}
    if expressions:
        selector["matchExpressions"] = list(expressions)
    return {
        "matrix": {
            "generators": [
                {"clusters": {"selector": selector}},
                {"list": {"elements": [{"path": p} for p in paths]}},
            ]
        }
    }


def appset(*generators: dict, path: str = "{{ .path }}", repo: str = IN_TREE) -> dict:
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "ApplicationSet",
        "metadata": {"name": "dashboards"},
        "spec": {
            "generators": list(generators),
            "template": {"spec": {"source": {"repoURL": repo, "path": path}}},
        },
    }


def env(operator: str, *values: str):
    """A requirement on the environment label."""
    return roots.Requirement("environment", operator, values)


def root(labels: dict[str, str] | None = None, *expressions):
    """A root landing where `labels` and `expressions` select."""
    return roots.Root(REPO / "x", labels or {}, tuple(expressions))


class Planted(unittest.TestCase):
    """roots() over a tree and an ApplicationSet written for the case."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tree = pathlib.Path(tmp.name)
        for name in ("base", "hub"):
            (self.tree / "dashboards" / name).mkdir(parents=True)
        for patch in (
            mock.patch.object(roots, "ROOT", self.tree),
            mock.patch.object(roots.dms, "environments", return_value=["development"]),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def read(self, *docs: dict) -> list:
        path = self.tree / "dashboards.yaml"
        path.write_text(yaml.safe_dump_all(docs))
        return roots.roots(path)

    def refused(self, *docs: dict) -> str:
        with (
            self.assertRaises(SystemExit) as raised,
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            self.read(*docs)
        self.assertEqual(raised.exception.code, roots.gatelib.CANNOT_RUN)
        return out.getvalue()


class EveryRootAndWhereItLands(Planted):
    def test_each_generator_places_its_own_roots(self):
        found = self.read(
            appset(generator(FULL, "dashboards/base"), generator(HUB, "dashboards/hub"))
        )
        self.assertEqual(
            [(r.name, dict(r.labels), r.expressions) for r in found],
            [("dashboards/base", FULL, ()), ("dashboards/hub", HUB, ())],
        )

    def test_a_generators_match_expressions_place_its_root(self):
        found = self.read(
            appset(
                generator(FULL, "dashboards/base"),
                generator(FULL, "dashboards/hub", expressions=(NOT_HUB,)),
            )
        )
        self.assertEqual(
            [(r.name, dict(r.labels), r.expressions) for r in found],
            [("dashboards/base", FULL, ()), ("dashboards/hub", FULL, (env("NotIn", "hub"),))],
        )
        self.assertEqual(found[1].where(), "environment notin (hub), observability/tier=full")

    def test_generators_making_one_selection_in_any_order_place_one_root(self):
        tier = {"key": "observability/tier", "operator": "Exists"}
        found = self.read(
            appset(
                generator({}, "dashboards/base", expressions=(NOT_HUB, tier)),
                generator({}, "dashboards/base", expressions=(tier, NOT_HUB, NOT_HUB)),
            )
        )
        self.assertEqual(
            [(r.name, r.expressions) for r in found],
            [
                (
                    "dashboards/base",
                    (env("NotIn", "hub"), roots.Requirement("observability/tier", "Exists")),
                )
            ],
        )

    def test_the_template_path_is_expanded_as_argo_cd_expands_it(self):
        found = self.read(appset(generator(FULL, "dashboards"), path="{{ .path }}/base"))
        self.assertEqual([r.name for r in found], ["dashboards/base"])

    def test_a_source_in_another_repository_is_no_root_here(self):
        out = self.refused(
            appset(generator(FULL, "dashboards/base"), repo="https://example.com/r.git")
        )
        self.assertIn("delivers no kustomize root from this repository", out)

    def test_a_root_that_is_not_a_directory_is_refused(self):
        out = self.refused(appset(generator(FULL, "dashboards/gone")))
        self.assertIn("delivers dashboards/gone, which is not a directory", out)

    def test_a_root_two_generators_place_differently_is_refused(self):
        out = self.refused(
            appset(generator(FULL, "dashboards/base"), generator(HUB, "dashboards/base"))
        )
        self.assertIn("generators that select different clusters", out)
        self.assertIn("(environment=hub, observability/tier=full | observability/tier=full)", out)

    def test_a_root_two_generators_place_apart_by_an_expression_alone_is_refused(self):
        out = self.refused(
            appset(
                generator(FULL, "dashboards/base"),
                generator(FULL, "dashboards/base", expressions=(NOT_HUB,)),
            )
        )
        self.assertIn("dashboards/base is deployed through generators that select different", out)
        self.assertIn(
            "(environment notin (hub), observability/tier=full | observability/tier=full)", out
        )

    def test_an_expression_kubernetes_would_not_read_is_refused(self):
        for entry in (
            "junk",
            {"operator": "Exists"},
            {"key": "", "operator": "Exists"},
            {"key": "environment", "operator": "Near", "values": ["hub"]},
            {"key": "environment", "operator": "Near"},
            {"key": "environment", "operator": "In"},
            {"key": "environment", "operator": "NotIn", "values": "hub"},
            {"key": "environment", "operator": "In", "values": [1]},
            {"key": "environment", "operator": "Exists", "values": ["hub"]},
        ):
            with self.subTest(entry=entry):
                out = self.refused(appset(generator(FULL, "dashboards/base", expressions=(entry,))))
                self.assertIn(
                    f"dashboards.yaml selects clusters by {entry!r}, which is not a "
                    "matchExpressions entry Kubernetes reads.",
                    out,
                )

    def test_an_applicationset_that_is_not_there_is_refused(self):
        with (
            self.assertRaises(SystemExit) as raised,
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            roots.roots(self.tree / "gone.yaml")
        self.assertEqual(raised.exception.code, roots.gatelib.CANNOT_RUN)
        self.assertIn("gone.yaml does not exist", out.getvalue())

    def test_a_root_in_the_tree_no_generator_delivers_is_refused(self):
        for name in ("base", "hub"):
            (self.tree / "dashboards" / name / "kustomization.yaml").write_text("resources: []\n")
        out = self.refused(appset(generator(FULL, "dashboards/base")))
        self.assertIn(
            "dashboards/hub is a kustomize root no generator in dashboards.yaml delivers", out
        )
        both = appset(generator(FULL, "dashboards/base"), generator(HUB, "dashboards/hub"))
        self.assertEqual([r.name for r in self.read(both)], ["dashboards/base", "dashboards/hub"])

    def test_one_applicationset_and_only_one_delivers_the_roots(self):
        out = self.refused({"kind": "ConfigMap"})
        self.assertIn("holds 0 ApplicationSets", out)
        one = appset(generator(FULL, "dashboards/base"))
        self.assertIn("holds 2 ApplicationSets", self.refused(one, one))


class ReachesWherever(unittest.TestCase):
    """A cluster meets a selector when each label it names takes a value the
    selector allows, so a root reaches wherever another does when, label by
    label, the other allows nothing it does not."""

    BASE = roots.Root(REPO / "dashboards" / "base", FULL)
    HUB_ROOT = roots.Root(REPO / "dashboards" / "hub", HUB)

    def test_a_wider_root_reaches_wherever_a_narrower_one_lands(self):
        self.assertTrue(self.BASE.reaches_wherever(self.HUB_ROOT))

    def test_a_narrower_root_does_not_reach_wherever_a_wider_one_lands(self):
        self.assertFalse(self.HUB_ROOT.reaches_wherever(self.BASE))

    def test_a_root_reaches_wherever_it_lands_itself(self):
        self.assertTrue(self.HUB_ROOT.reaches_wherever(self.HUB_ROOT))

    def test_roots_asking_for_different_values_reach_neither_way(self):
        agents = roots.Root(REPO / "x", {"observability/tier": "full", "environment": "dev"})
        self.assertFalse(agents.reaches_wherever(self.HUB_ROOT))
        self.assertFalse(self.HUB_ROOT.reaches_wherever(agents))

    def test_every_requirement_a_selector_can_make(self):
        dev = {"environment": "development"}
        spokes = root(FULL, env("NotIn", "hub"))
        cases = (
            ("base reaches the spokes", root(FULL), spokes, True),
            ("the spokes do not reach the hub", spokes, root(HUB), False),
            ("the spokes do not reach wherever base does", spokes, root(FULL), False),
            (
                "a wider exclusion does not reach wherever a narrower one does",
                root({}, env("NotIn", "development", "hub")),
                root({}, env("NotIn", "hub")),
                False,
            ),
            (
                "a narrower exclusion reaches wherever a wider one does",
                root({}, env("NotIn", "hub")),
                root({}, env("NotIn", "development", "hub")),
                True,
            ),
            (
                "a listing reaches wherever one of its values is the label",
                root({}, env("In", "development", "staging")),
                root(dev),
                True,
            ),
            (
                "a label does not reach wherever a listing allows another value",
                root(dev),
                root({}, env("In", "development", "staging")),
                False,
            ),
            (
                "an exclusion reaches a listing of none of its values",
                root({}, env("NotIn", "hub")),
                root({}, env("In", "development")),
                True,
            ),
            (
                "an exclusion does not reach a listing of one of its values",
                root({}, env("NotIn", "hub")),
                root({}, env("In", "development", "hub")),
                False,
            ),
            (
                "a listing does not reach wherever an exclusion does",
                root({}, env("In", "development")),
                root({}, env("NotIn", "hub")),
                False,
            ),
            ("Exists reaches wherever the label is set", root({}, env("Exists")), root(dev), True),
            (
                "Exists does not reach a cluster without the label",
                root({}, env("Exists")),
                root({}, env("NotIn", "hub")),
                False,
            ),
            (
                "an exclusion reaches a cluster without the label",
                root({}, env("NotIn", "hub")),
                root({}, env("DoesNotExist")),
                True,
            ),
            (
                "DoesNotExist does not reach a cluster carrying the label",
                root({}, env("DoesNotExist")),
                root({}, env("NotIn", "hub")),
                False,
            ),
            (
                "two exclusions of one label leave out both values",
                root({}, env("NotIn", "hub"), env("NotIn", "development")),
                root({}, env("In", "development")),
                False,
            ),
            (
                "an exclusion narrows a listing that follows it",
                root({}, env("NotIn", "hub"), env("In", "development", "hub")),
                root(dev),
                True,
            ),
            (
                "an exclusion narrows a label it follows",
                root(dev, env("NotIn", "hub")),
                root(dev),
                True,
            ),
            (
                "a listing narrows a label it follows",
                root(dev, env("In", "development", "staging")),
                root({"environment": "staging"}),
                False,
            ),
            (
                "every root reaches a selector no cluster meets",
                root(HUB),
                root({"environment": "hub"}, env("NotIn", "hub")),
                True,
            ),
            (
                "a selector no cluster meets reaches no cluster",
                root({"environment": "hub"}, env("NotIn", "hub")),
                root(FULL),
                False,
            ),
        )
        for name, mine, theirs, expected in cases:
            with self.subTest(name):
                self.assertIs(mine.reaches_wherever(theirs), expected)

    def test_two_selectors_meet_where_both_select(self):
        both = roots.Selector(FULL).meet(roots.Selector({}, (env("NotIn", "hub"),)))
        self.assertEqual(both, roots.Selector(FULL, (env("NotIn", "hub"),)))
        self.assertTrue(both.reaches_wherever(root(FULL, env("NotIn", "hub")).selector))
        self.assertFalse(both.reaches_wherever(roots.Selector(FULL)))
        self.assertTrue(roots.Selector(FULL).reaches_wherever(both))

    def test_a_label_two_selectors_require_apart_meets_on_no_cluster(self):
        apart = roots.Selector(HUB).meet(roots.Selector({"environment": "staging"}))
        self.assertEqual(
            apart,
            roots.Selector(FULL, (env("In", "hub"), env("In", "staging"))),
        )
        self.assertTrue(roots.Selector({"environment": "production"}).reaches_wherever(apart))
        self.assertEqual(
            apart.where(), "environment in (hub), environment in (staging), observability/tier=full"
        )

    def test_a_requirement_negated_holds_wherever_it_does_not(self):
        for requirement in (
            env("In", "hub"),
            env("NotIn", "hub"),
            env("Exists"),
            env("DoesNotExist"),
        ):
            with self.subTest(str(requirement)):
                apart = roots.Selector({}, (requirement,)).meet(
                    roots.Selector({}, (requirement.negated(),))
                )
                self.assertTrue(apart.empty)
                self.assertEqual(requirement.negated().negated(), requirement)

    def test_a_selector_no_cluster_meets_is_empty(self):
        self.assertTrue(roots.Selector({}, (env("Exists"), env("DoesNotExist"))).empty)
        self.assertFalse(roots.Selector().empty)
        self.assertFalse(roots.Selector({}, (env("DoesNotExist"),)).empty)

    def test_selectors_covering_another_between_them(self):
        """Every cluster the first selects is one some selector after it does."""
        anywhere, full = roots.Selector(), roots.Selector(FULL)
        hub = roots.Selector({"environment": "hub"})
        spokes = roots.Selector({}, (env("NotIn", "hub"),))
        dev = roots.Selector({}, (env("In", "development"),))
        rest = roots.Selector({}, (env("NotIn", "development", "hub"),))
        cases = (
            ("one that reaches it", full, (anywhere,), True),
            ("two that split a label", full, (spokes, hub), True),
            ("the two the other way about", full, (hub, spokes), True),
            ("one of the two alone", full, (spokes,), False),
            ("three that split a label", anywhere, (dev, hub, rest), True),
            ("two of the three", anywhere, (dev, rest), False),
            (
                "one narrower by a second label",
                anywhere,
                (spokes, roots.Selector(HUB)),
                False,
            ),
            ("that one, for full-tier clusters", full, (spokes, roots.Selector(HUB)), True),
            ("none", hub, (), False),
            ("none, for a selector no cluster meets", hub.meet(spokes), (), True),
        )
        for name, mine, others, expected in cases:
            with self.subTest(name):
                self.assertIs(mine.covered_by(others), expected)

    def test_how_a_root_is_named(self):
        self.assertEqual(self.HUB_ROOT.name, "dashboards/hub")
        self.assertEqual(self.HUB_ROOT.alerting, REPO / "dashboards" / "hub" / "alerting")
        self.assertEqual(self.HUB_ROOT.where(), "environment=hub, observability/tier=full")
        self.assertEqual(roots.Root(REPO).where(), "every cluster")
        self.assertEqual(roots.relative(pathlib.Path("/elsewhere")), "/elsewhere")

    def test_each_requirement_is_spelled_as_a_label_selector_string(self):
        self.assertEqual(
            str(env("In", "development", "staging")), "environment in (development,staging)"
        )
        self.assertEqual(str(env("NotIn", "hub")), "environment notin (hub)")
        self.assertEqual(str(env("Exists")), "environment")
        self.assertEqual(str(env("DoesNotExist")), "!environment")


class TheShippedRoots(unittest.TestCase):
    """Over the tree: the roots the catalog's ApplicationSet delivers."""

    OTHERS = (
        "dashboards/agent-platform",
        "dashboards/falco",
        "dashboards/hub",
        "dashboards/opencost",
        "dashboards/spokes",
        "dashboards/velero",
    )

    def test_base_lands_everywhere_the_others_do(self):
        found = {r.name: r for r in roots.roots()}
        self.assertEqual(sorted(found), sorted(("dashboards/base", *self.OTHERS)))
        for name in self.OTHERS:
            with self.subTest(root=name):
                self.assertTrue(found["dashboards/base"].reaches_wherever(found[name]))
                self.assertFalse(found[name].reaches_wherever(found["dashboards/base"]))
        self.assertEqual(
            dict(found["dashboards/agent-platform"].labels),
            {"observability/tier": "full", "eks-agent-platform/enabled": "true"},
        )

    def test_the_spoke_roots_land_on_every_full_tier_cluster_but_the_hub(self):
        """The systems every spoke runs, Falco among them, leave the hub out by
        this expression."""
        found = {r.name: r for r in roots.roots()}
        for name in ("dashboards/falco", "dashboards/spokes"):
            with self.subTest(root=name):
                spoke = found[name]
                self.assertEqual(
                    (dict(spoke.labels), spoke.expressions), (FULL, (env("NotIn", "hub"),))
                )
                self.assertFalse(spoke.reaches_wherever(found["dashboards/hub"]))
                self.assertFalse(found["dashboards/hub"].reaches_wherever(spoke))

    def test_the_velero_root_leaves_out_development_as_well(self):
        """Velero keeps no backups on the hub or in development, and
        addons-velero.yaml leaves both out by this expression."""
        found = {r.name: r for r in roots.roots()}
        velero = found["dashboards/velero"]
        self.assertEqual(
            (dict(velero.labels), velero.expressions), (FULL, (env("NotIn", "development", "hub"),))
        )
        self.assertTrue(found["dashboards/spokes"].reaches_wherever(velero))
        self.assertFalse(velero.reaches_wherever(found["dashboards/spokes"]))

    def test_the_opencost_root_lands_where_managed_monitoring_is_enabled(self):
        found = {r.name: r for r in roots.roots()}
        self.assertEqual(
            dict(found["dashboards/opencost"].labels), {**FULL, "monitoring/managed": "true"}
        )


class TheRenderIsReadAsKubernetesReadsIt(unittest.TestCase):
    """Loading the module is what does it, for every gate that reads a render."""

    def test_a_plain_equals_is_a_string(self):
        """kustomize writes a matcher's operator unquoted, and PyYAML stops at it."""
        self.assertEqual(
            yaml.safe_load("- - severity\n  - =\n  - page\n"), [["severity", "=", "page"]]
        )


if __name__ == "__main__":
    unittest.main()
