"""Unit tests for scripts/kustomize-roots.py, the roots every cluster renders alike.

The Taskfile's kustomize:build and render build what it prints.
These hold which sources it reads as such a root, which it leaves to the overlay
walk or to another renderer, what a source naming a path that is not here is
reported as, and what main() prints and exits with. The last cases read the real
tree, and the two workflows that list the roots themselves.
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import re
import tempfile
import unittest
from typing import Any
from unittest import mock

import yaml
from gateloader import load

kr = load("kustomize-roots")
REPO = pathlib.Path(__file__).resolve().parents[2]

IN_TREE = '{{ index .metadata.annotations "gitops/repo-url" }}'


class Roots(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.appsets = self.root / "applicationsets"
        self.appsets.mkdir()
        patch = mock.patch.object(kr, "ROOT", self.root)
        patch.start()
        self.addCleanup(patch.stop)

    def kustomization(self, path: str) -> None:
        (self.root / path).mkdir(parents=True)
        (self.root / path / "kustomization.yaml").write_text("resources: []\n")

    def directory(self, path: str) -> None:
        (self.root / path).mkdir(parents=True)
        (self.root / path / "configmap.yaml").write_text("kind: ConfigMap\n")

    def appset(self, name: str, sources: list[dict], elements: list[dict] | None = None) -> None:
        generators: list[dict[str, Any]] = [{"clusters": {}}]
        if elements is not None:
            generators = [
                {"matrix": {"generators": [{"clusters": {}}, {"list": {"elements": elements}}]}}
            ]
        doc = {
            "kind": "ApplicationSet",
            "spec": {"generators": generators, "template": {"spec": {"sources": sources}}},
        }
        (self.appsets / name).write_text(yaml.safe_dump(doc))

    def test_a_source_that_reads_no_environment_is_a_root(self):
        self.kustomization("dashboards/base")
        self.kustomization("addons/x/stores")
        self.appset("a.yaml", [{"repoURL": IN_TREE, "path": "dashboards/base"}])
        self.appset(
            "b.yaml",
            [{"repoURL": IN_TREE, "path": "{{ .path }}"}],
            [{"path": "addons/x/stores"}, {"path": "dashboards/base"}],
        )
        self.assertEqual(kr.roots(self.appsets), (["addons/x/stores", "dashboards/base"], []))

    def test_a_source_that_reads_the_environment_is_left_to_the_overlay_walk(self):
        self.kustomization("addons/x/y/overlays/staging")
        env = '{{ .path }}/overlays/{{ index .metadata.labels "environment" }}'
        self.appset("a.yaml", [{"repoURL": IN_TREE, "path": env}], [{"path": "addons/x/y"}])
        self.assertEqual(kr.roots(self.appsets), ([], []))

    def test_what_is_not_an_in_tree_kustomize_root(self):
        self.kustomization("tenants/a")
        self.kustomization("dashboards/raw")
        self.directory("addons/x/plain")
        self.appset(
            "a.yaml",
            [
                {"repoURL": "https://charts.example", "chart": "c", "targetRevision": "1.0.0"},
                {"repoURL": IN_TREE, "ref": "values"},
                {"repoURL": "https://git.example/tenants", "path": "tenants/a"},
                {"repoURL": IN_TREE, "path": "addons/x/plain"},
                {"repoURL": IN_TREE, "path": "dashboards/raw", "directory": {"recurse": True}},
                {"repoURL": IN_TREE, "path": "tenants/{{ .path.basename }}"},
            ],
        )
        # A document that is not an ApplicationSet is not read, whatever it holds.
        self.kustomization("addons/x/other")
        other = {
            "kind": "ConfigMap",
            "spec": {
                "generators": [{"clusters": {}}],
                "template": {"spec": {"sources": [{"repoURL": IN_TREE, "path": "addons/x/other"}]}},
            },
        }
        (self.appsets / "b.yaml").write_text(yaml.safe_dump(other) + "---\n\n---\n- a list\n")
        self.assertEqual(kr.roots(self.appsets), ([], []))

    def test_a_path_that_is_not_a_directory_here_is_a_finding(self):
        self.appset("a.yaml", [{"repoURL": IN_TREE, "path": "dashboards/gone"}])
        self.assertEqual(
            kr.roots(self.appsets),
            ([], ["a.yaml renders `dashboards/gone`, which is not a directory here"]),
        )


class Main(unittest.TestCase):
    def run_main(self, found: list[str], missing: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(kr, "roots", return_value=(found, missing)),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = kr.main()
        return code, out.getvalue(), err.getvalue()

    def test_each_root_is_printed_on_a_line_of_its_own(self):
        self.assertEqual(self.run_main(["a/b", "c"], []), (0, "a/b\nc\n", ""))

    def test_a_path_that_is_not_here_fails_the_run_naming_it(self):
        code, out, err = self.run_main(
            ["a/b"], ["x.yaml renders `gone`, which is not a directory here"]
        )
        self.assertEqual((code, out), (1, ""))
        self.assertEqual(err, "x.yaml renders `gone`, which is not a directory here\n")

    def test_no_root_at_all_cannot_run(self):
        code, out, err = self.run_main([], [])
        self.assertEqual((code, out), (kr.gatelib.CANNOT_RUN, ""))
        self.assertIn("Cannot run: no ApplicationSet under", err)


class TheTree(unittest.TestCase):
    def test_the_roots_this_tree_renders_alike(self):
        self.assertEqual(
            kr.roots(),
            (
                [
                    "addons/bootstrap/secret-stores",
                    "addons/bootstrap/secret-stores-managed",
                    "dashboards/agent-platform",
                    "dashboards/base",
                    "dashboards/falco",
                    "dashboards/hub",
                    "dashboards/opencost",
                    "dashboards/spokes",
                    "dashboards/velero",
                ],
                [],
            ),
        )


class TheWorkflowsLists(unittest.TestCase):
    """CI's validate job and the diff workflow each write the roots out by hand,
    where the Taskfile asks this script, so each list is held to what it derives."""

    # The roots neither workflow renders, so the validate job's schema and
    # misconfiguration gates never read them: `task render` and `task scan` do.
    # Removed by the change that has both workflows render what the script prints.
    LEFT_OUT = ("dashboards/opencost", "dashboards/spokes", "dashboards/velero")

    LIST = re.compile(r"^ +for dir in ((?:addons|dashboards)/[^;]+); do$", re.MULTILINE)

    def test_each_workflow_renders_every_root_but_those_recorded(self):
        found, _ = kr.roots()
        for name in ("ci.yml", "diff.yml"):
            with self.subTest(workflow=name):
                text = (REPO / ".github" / "workflows" / name).read_text(encoding="utf-8")
                (listed,) = self.LIST.findall(text)
                self.assertEqual(
                    sorted([*listed.split(), *self.LEFT_OUT]),
                    found,
                    "a root is in neither the workflow's list nor LEFT_OUT, or in both",
                )


if __name__ == "__main__":
    unittest.main()
