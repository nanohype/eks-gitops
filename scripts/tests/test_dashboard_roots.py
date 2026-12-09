"""Unit tests for scripts/dashboard_roots.py, the roots the alert gates read.

The three alert gates take every root, and where each lands, from here. So a
root this misses is a root none of them reads, and a placement this gets wrong
is one every one of their verdicts rests on. These hold the derivation against
ApplicationSets written for each case, the one shipped included, and the
reading of "reaches every cluster another root does" in both directions.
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
IN_TREE = '{{ index .metadata.annotations "gitops/repo-url" }}'


def generator(labels: dict[str, str], *paths: str) -> dict:
    """A matrix generator placing each of `paths` on the clusters `labels` select."""
    return {
        "matrix": {
            "generators": [
                {
                    "clusters": {
                        "selector": {
                            "matchLabels": {"argocd.argoproj.io/secret-type": "cluster", **labels}
                        }
                    }
                },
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
            [(r.name, dict(r.labels)) for r in found],
            [("dashboards/base", FULL), ("dashboards/hub", HUB)],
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
    """A cluster matches a selector carrying labels it has all of, so a root
    reaches wherever another does when it asks for nothing the other does not."""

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

    def test_how_a_root_is_named(self):
        self.assertEqual(self.HUB_ROOT.name, "dashboards/hub")
        self.assertEqual(self.HUB_ROOT.alerting, REPO / "dashboards" / "hub" / "alerting")
        self.assertEqual(self.HUB_ROOT.where(), "environment=hub, observability/tier=full")
        self.assertEqual(roots.Root(REPO).where(), "every cluster")
        self.assertEqual(roots.relative(pathlib.Path("/elsewhere")), "/elsewhere")


class TheShippedRoots(unittest.TestCase):
    """Over the tree: the roots the catalog's ApplicationSet delivers."""

    def test_base_lands_everywhere_the_others_do(self):
        found = {r.name: r for r in roots.roots()}
        self.assertEqual(
            sorted(found), ["dashboards/agent-platform", "dashboards/base", "dashboards/hub"]
        )
        for name in ("dashboards/agent-platform", "dashboards/hub"):
            with self.subTest(root=name):
                self.assertTrue(found["dashboards/base"].reaches_wherever(found[name]))
                self.assertFalse(found[name].reaches_wherever(found["dashboards/base"]))
        self.assertEqual(
            dict(found["dashboards/agent-platform"].labels),
            {"observability/tier": "full", "eks-agent-platform/enabled": "true"},
        )


if __name__ == "__main__":
    unittest.main()
