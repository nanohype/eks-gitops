"""Unit tests for the render-determinism gate.

The gate's verdict rests on three things: which sources it renders (a source it
never renders is a source it certifies without reading), how it decides two
renders differ, and how it holds that difference to NONDETERMINISTIC in both
directions. Each is driven here against stand-ins for helm, kustomize and the
catalog renderer, so no chart is fetched and nothing is rendered for real.
"""

from __future__ import annotations

import contextlib
import io
import itertools
import pathlib
import subprocess
import tempfile
import types
import unittest
from typing import Any
from unittest import mock

import yaml
from gateloader import load

rd = load("check-render-determinism")

SECRET = "apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\n  namespace: ns\ndata:\n  seed: {}\n"
CONFIG = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n  namespace: ns\ndata:\n  k: v\n"


def quiet(fn, *args, **kwargs):
    """Call `fn` with its stdout swallowed; (result, stdout)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        result = fn(*args, **kwargs)
    return result, out.getvalue()


def rendering(source="addons/a/x", env="development", outputs=None) -> Any:
    """A Rendering that returns each of `outputs` in turn."""
    it = iter(outputs or [])
    return rd.Rendering(source, env, f"x for {source}", lambda: next(it))


def ok(manifest: str) -> tuple[bool, str, str]:
    return (True, "rendered", manifest)


class ObjectsAndTheirKeys(unittest.TestCase):
    def test_a_namespaced_object(self):
        doc = {"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s", "namespace": "ns"}}
        self.assertEqual(rd.object_key(doc), "v1/Secret/ns/s")

    def test_a_cluster_scoped_object(self):
        doc = {"apiVersion": "g.io/v1", "kind": "Webhook", "metadata": {"name": "n"}}
        self.assertEqual(rd.object_key(doc), "g.io/v1/Webhook/n")

    def test_one_name_in_two_groups_is_two_objects(self):
        stream = (
            "apiVersion: a.io/v1\nkind: Certificate\nmetadata:\n  name: c\n---\n"
            "apiVersion: b.io/v1\nkind: Certificate\nmetadata:\n  name: c\n"
        )
        self.assertEqual(
            list(rd.objects(stream)), ["a.io/v1/Certificate/c", "b.io/v1/Certificate/c"]
        )

    def test_a_generated_name_and_no_name(self):
        generated = {"apiVersion": "batch/v1", "kind": "Job", "metadata": {"generateName": "g-"}}
        self.assertEqual(rd.object_key(generated), "batch/v1/Job/g-")
        self.assertEqual(rd.object_key({"apiVersion": "batch/v1", "kind": "Job"}), "batch/v1/Job/?")

    def test_unnamed_objects_are_told_apart_by_place(self):
        job = "apiVersion: batch/v1\nkind: Job\nmetadata:\n  generateName: g-\n"
        stream = job + "---\n" + job + "---\napiVersion: batch/v1\nkind: Job\n"
        self.assertEqual(
            list(rd.objects(stream)), ["batch/v1/Job/g-#1", "batch/v1/Job/g-#2", "batch/v1/Job/?#1"]
        )

    def test_a_name_twice_in_one_render(self):
        with self.assertRaises(rd.DuplicateObject) as raised:
            rd.objects(CONFIG + "---\n" + CONFIG)
        self.assertEqual(str(raised.exception), "v1/ConfigMap/ns/c")

    def test_the_stream_skips_what_is_not_an_object(self):
        stream = "---\n# only a comment\n---\n- a list\n---\nkind: ''\n---\n" + CONFIG
        self.assertEqual(list(rd.objects(stream)), ["v1/ConfigMap/ns/c"])

    def test_a_bare_equals_reads_as_the_api_server_reads_it(self):
        stream = "apiVersion: v1\nkind: CRD\nmetadata:\n  name: c\nspec:\n  enum: [=]\n"
        self.assertEqual(rd.objects(stream)["v1/CRD/c"]["spec"]["enum"], ["="])


class RecordedPaths(unittest.TestCase):
    def test_any_index_and_nothing_else(self):
        pattern = rd.path_pattern(".webhooks[*].clientConfig.caBundle")
        self.assertTrue(pattern.match(".webhooks[0].clientConfig.caBundle"))
        self.assertTrue(pattern.match(".webhooks[12].clientConfig.caBundle"))
        self.assertFalse(pattern.match(".webhooks[x].clientConfig.caBundle"))
        self.assertFalse(pattern.match(".webhooks[0].clientConfig.caBundle.extra"))
        self.assertFalse(pattern.match(".prefix.webhooks[0].clientConfig.caBundle"))

    def test_a_literal_path_is_literal(self):
        pattern = rd.path_pattern(".data.ca.crt")
        self.assertTrue(pattern.match(".data.ca.crt"))
        self.assertFalse(pattern.match(".data.caXcrt"))


class WhereTwoRendersDiffer(unittest.TestCase):
    def test_leaves_walk_maps_and_lists(self):
        found = dict(rd.leaves({"a": {"b": [1, {"c": 2}]}, "d": "e"}))
        self.assertEqual(found, {".a.b[0]": 1, ".a.b[1].c": 2, ".d": "e"})

    def test_the_paths_that_changed(self):
        first = {"data": {"seed": "x", "same": "y"}, "only": "first"}
        second = {"data": {"seed": "z", "same": "y"}}
        self.assertEqual(rd.changed(first, second), [".data.seed", ".only"])

    def test_an_object_one_pass_did_not_render(self):
        self.assertEqual(rd.changed(None, {"a": 1}), ["(rendered by one pass only)"])
        self.assertEqual(rd.changed({"a": 1}, None), ["(rendered by one pass only)"])

    def test_identical_renders_differ_nowhere(self):
        stream = rd.objects(SECRET.format("a") + "---\n" + CONFIG)
        self.assertEqual(rd.differences(stream, stream), {})

    def test_a_regenerated_value(self):
        first = rd.objects(SECRET.format("a") + "---\n" + CONFIG)
        second = rd.objects(SECRET.format("b") + "---\n" + CONFIG)
        self.assertEqual(rd.differences(first, second), {"v1/Secret/ns/s": [".data.seed"]})


class TheSources(unittest.TestCase):
    """Which sources the gate renders, and how each is rendered."""

    def test_a_helm_unit_renders_through_render_addons(self):
        unit = types.SimpleNamespace(
            path="addons/a/x",
            chart="x",
            version="1.0.0",
            namespace="x-ns",
            cluster_labels={"observability/tier": "full"},
            placement_refused="its generators select apart",
        )
        with mock.patch.object(rd.ra, "template", return_value=ok(CONFIG)) as template:
            r = rd.helm_unit(unit, "staging")
            self.assertEqual(r.render(), ok(CONFIG))
        template.assert_called_once_with(unit, "staging")
        self.assertEqual(
            (r.source, r.env, r.what, r.namespace), ("addons/a/x", "staging", "x 1.0.0", "x-ns")
        )
        self.assertEqual(r.cluster_labels, {"observability/tier": "full"})
        self.assertEqual(r.placement_refused, "its generators select apart")

    def test_an_overlay_builds_with_helm_enabled(self):
        r = rd.kustomize_source("addons/a/k/overlays/production", {"observability/tier": "floor"})
        self.assertEqual((r.source, r.env), ("addons/a/k", "production"))
        self.assertEqual(
            (r.cluster_labels, r.placement_refused), ({"observability/tier": "floor"}, "")
        )
        split = rd.kustomize_source("addons/a/k/overlays/production", {}, "its generators split")
        self.assertEqual(split.placement_refused, "its generators split")
        built = subprocess.CompletedProcess([], 0, CONFIG, "")
        with mock.patch.object(rd.gatelib, "run", return_value=built) as run:
            self.assertEqual(r.render(), ok(CONFIG))
        self.assertEqual(run.call_args.args[0][:3], ["kustomize", "build", "--enable-helm"])
        self.assertEqual(run.call_args.kwargs["timeout"], rd.KUSTOMIZE_TIMEOUT)

    def test_a_kustomization_with_no_overlays(self):
        self.assertEqual(rd.kustomize_source("policies/flat", {}).env, "-")

    def test_a_build_that_fails_says_why(self):
        r = rd.kustomize_source("addons/a/k/overlays/hub", {})
        on_stderr = subprocess.CompletedProcess([], 1, "", "no such resource\n")
        with mock.patch.object(rd.gatelib, "run", return_value=on_stderr):
            self.assertEqual(r.render(), (False, "no such resource", ""))
        on_stdout = subprocess.CompletedProcess([], 1, "Error: bad\n", "")
        with mock.patch.object(rd.gatelib, "run", return_value=on_stdout):
            self.assertEqual(r.render(), (False, "Error: bad", ""))

    def test_a_catalog_chart(self):
        chart = types.SimpleNamespace(path="catalog/d/chart")
        r = rd.catalog_chart(chart, "hub")
        self.assertEqual((r.source, r.env), ("catalog/d/chart", "hub"))
        with mock.patch.object(rd.catalog, "render", return_value=CONFIG):
            self.assertEqual(r.render(), ok(CONFIG))
        for exc in (rd.catalog.RenderFailed("bad values"), rd.catalog.CannotRender("hung")):
            with mock.patch.object(rd.catalog, "render", side_effect=exc):
                self.assertEqual(r.render(), (False, str(exc), ""))


class TheKustomizeSources(unittest.TestCase):
    """kustomize_sources, over a tree of ApplicationSets and stand-ins for the
    directory-size gate's source helpers."""

    CATALOG = '{{ index .metadata.annotations "gitops/repo-url" }}'
    FULL = {"observability/tier": "full"}
    FLOOR = {"observability/tier": "floor"}
    ONE_GENERATOR = (
        "kind: ApplicationSet\nspec:\n  generators:\n"
        "    - clusters: {selector: {matchLabels: {observability/tier: full}}}\n"
    )

    @staticmethod
    def expand(path: str, elements: list[dict], envs: list[str]) -> list[str]:
        bases = [e["path"] for e in elements] or [None]
        return [
            (path.replace("{{ .path }}", base) if base else path).replace("{{ env }}", env)
            for base in bases
            for env in envs
        ]

    @staticmethod
    def matrix(labels: dict[str, str], *paths: str) -> dict:
        return {
            "matrix": {
                "generators": [
                    {"clusters": {"selector": {"matchLabels": labels}}},
                    {"list": {"elements": [{"path": p} for p in paths]}},
                ]
            }
        }

    def placed(
        self, appset_text: str, sources: list[dict], kinds: dict[str, str]
    ) -> dict[str, Any]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        (root / "applicationsets").mkdir()
        (root / "applicationsets" / "a.yaml").write_text(appset_text)
        for rel in kinds:
            (root / rel).mkdir(parents=True)
        dms = types.SimpleNamespace(
            environments=lambda: ["development"],
            sources_of=lambda doc: sources,
            expand=self.expand,
            explicit_type=lambda src: src.get("type"),
            discovered_type=lambda local: kinds[local.relative_to(root).as_posix()],
            URL_ANNOTATION="gitops/repo-url",
        )
        with (
            mock.patch.object(rd, "ROOT", root),
            mock.patch.object(rd, "APPSET_DIR", root / "applicationsets"),
            mock.patch.object(rd, "dms", dms),
        ):
            return rd.kustomize_sources()

    def paths(self, appset_text: str, sources: list[dict], kinds: dict[str, str]) -> list[str]:
        return list(self.placed(appset_text, sources, kinds))

    def test_only_in_tree_kustomizations(self):
        sources = [
            {"chart": "c", "repoURL": "https://charts"},  # a chart: render-addons' unit
            {"repoURL": "https://github.com/o/r", "path": "crds"},  # another repository
            {"repoURL": self.CATALOG, "path": "k/overlays/{{ env }}"},
            {"repoURL": self.CATALOG, "path": "flat"},  # a plain directory
            {"repoURL": self.CATALOG, "path": "forced", "type": "Kustomize"},
            {"repoURL": self.CATALOG, "path": "{{ .unknown }}"},  # cannot be expanded
            {"repoURL": self.CATALOG, "path": "missing"},  # names no directory
        ]
        kinds = {"k/overlays/development": "Kustomize", "flat": "Directory", "forced": "Directory"}
        found = self.paths(self.ONE_GENERATOR + "---\nkind: ConfigMap\n", sources, kinds)
        self.assertEqual(found, ["forced", "k/overlays/development"])

    def test_an_applicationset_with_no_generator_deploys_nothing(self):
        sources = [{"repoURL": self.CATALOG, "path": "k"}]
        self.assertEqual(self.paths("kind: ApplicationSet\n", sources, {"k": "Kustomize"}), [])

    def test_each_overlay_is_placed_by_the_generator_that_names_it(self):
        doc = {
            "kind": "ApplicationSet",
            "spec": {"generators": [self.matrix(self.FULL, "a"), self.matrix(self.FLOOR, "b")]},
        }
        sources = [{"repoURL": self.CATALOG, "path": "{{ .path }}/overlays/{{ env }}"}]
        kinds = {"a/overlays/development": "Kustomize", "b/overlays/development": "Kustomize"}
        self.assertEqual(
            self.placed(yaml.safe_dump(doc), sources, kinds),
            {
                "a/overlays/development": rd.ra.Placement(self.FULL),
                "b/overlays/development": rd.ra.Placement(self.FLOOR),
            },
        )

    def test_an_overlay_two_generators_place_apart_is_refused(self):
        doc = {
            "kind": "ApplicationSet",
            "spec": {"generators": [self.matrix(self.FULL, "a"), self.matrix(self.FLOOR, "a")]},
        }
        sources = [{"repoURL": self.CATALOG, "path": "{{ .path }}/overlays/{{ env }}"}]
        found = self.placed(yaml.safe_dump(doc), sources, {"a/overlays/development": "Kustomize"})
        labels, refused = found["a/overlays/development"]
        self.assertEqual(labels, {})
        self.assertIn("a/overlays/development is deployed through generators", refused)

    def test_a_document_that_is_not_an_applicationset(self):
        sources = [{"repoURL": self.CATALOG, "path": "k"}]
        self.assertEqual(self.paths("- a list\n", sources, {"k": "Kustomize"}), [])


class EveryRendering(unittest.TestCase):
    def test_units_overlays_and_catalog_charts_in_every_environment(self):
        tier = {"observability/tier": "full"}
        floor = {"observability/tier": "floor"}
        unit = types.SimpleNamespace(
            path="addons/a/x",
            chart="x",
            version="1",
            namespace="x-ns",
            cluster_labels=tier,
            placement_refused="",
        )
        skipped = types.SimpleNamespace(
            path="addons/a/s",
            chart="s",
            version="1",
            namespace="s-ns",
            cluster_labels={},
            placement_refused="",
        )
        ra = types.SimpleNamespace(
            discover=lambda: [unit, skipped],
            SKIP_CHARTS={"s": "why"},
            ENVIRONMENTS=["development", "hub"],
            template=lambda u, env: ok(""),
        )
        chart = types.SimpleNamespace(path="catalog/d/chart")
        with (
            mock.patch.object(rd, "ra", ra),
            mock.patch.object(
                rd, "kustomize_sources", return_value={"k/overlays/development": (floor, "split")}
            ),
            mock.patch.object(rd.catalog, "discover", return_value=[chart]),
        ):
            work = rd.renderings()
        self.assertEqual(
            [(r.source, r.env) for r in work],
            [
                ("addons/a/x", "development"),
                ("addons/a/x", "hub"),
                ("k", "development"),
                ("catalog/d/chart", "development"),
                ("catalog/d/chart", "hub"),
            ],
        )
        # A Helm unit's renders and an overlay's carry the clusters their
        # generator selects; a catalog chart's carry none.
        self.assertEqual([dict(r.cluster_labels) for r in work], [tier, tier, floor, {}, {}])
        # And an overlay's refused placement travels with it.
        self.assertEqual([r.placement_refused for r in work], ["", "", "split", "", ""])


class ComparingTwoPasses(unittest.TestCase):
    def test_every_source_renders_once_before_any_renders_again(self):
        order: list[str] = []

        def render(name):
            def go():
                order.append(name)
                return ok(CONFIG)

            return go

        work = [rd.Rendering(n, "development", n, render(n)) for n in ("a", "b")]
        result = rd.compare(work)
        self.assertEqual(order, ["a", "b", "a", "b"])
        self.assertEqual((result.rendered, result.renders, result.differed), ({"a", "b"}, 2, {}))

    def test_a_difference_is_recorded_by_source_environment_and_object(self):
        work = [rendering(outputs=[ok(SECRET.format("a")), ok(SECRET.format("b"))])]
        result = rd.compare(work)
        self.assertEqual(
            result.differed, {"addons/a/x": {"development": {"v1/Secret/ns/s": [".data.seed"]}}}
        )
        self.assertEqual(result.seen, {"addons/a/x": {"v1/Secret/ns/s"}})

    def test_an_environment_with_nothing_to_render(self):
        result = rd.compare([rendering(outputs=[(True, "no env delta", "")])])
        self.assertEqual((result.rendered, result.renders, result.failures), (set(), 0, []))

    def test_a_first_render_that_fails_stops_before_the_second_pass(self):
        calls = itertools.count()

        def broken():
            next(calls)
            return (False, "unknown key", "")

        good = rendering(source="addons/a/y", outputs=[ok(CONFIG)])
        result = rd.compare([rd.Rendering("addons/a/x", "development", "x 1", broken), good])
        self.assertEqual(result.failures, ["x 1 (development) did not render: unknown key"])
        self.assertEqual((next(calls), result.renders), (1, 0))

    def test_a_second_render_that_fails(self):
        result = rd.compare([rendering(outputs=[ok(CONFIG), (False, "registry gone", "")])])
        self.assertEqual(
            result.failures,
            ["x for addons/a/x (development) rendered once and then did not: registry gone"],
        )
        self.assertEqual(result.renders, 0)

    def test_a_second_render_with_nothing_to_render(self):
        result = rd.compare([rendering(outputs=[ok(CONFIG), (True, "no env delta", "")])])
        self.assertIn("rendered once and then did not: no env delta", result.failures[0])

    def test_a_stream_that_is_not_yaml(self):
        result = rd.compare([rendering(outputs=[ok("a: [\n"), ok("a: [\n")])])
        self.assertIn("rendered a stream that is not YAML", result.failures[0])

    def test_a_render_naming_one_object_twice(self):
        twice = CONFIG + "---\n" + CONFIG
        good = rendering(source="addons/a/y", outputs=[ok(CONFIG), ok(CONFIG)])
        result = rd.compare([rendering(outputs=[ok(twice), ok(twice)]), good])
        self.assertEqual(len(result.duplicates), 1)
        self.assertIn(
            "addons/a/x (development): one render names v1/ConfigMap/ns/c twice",
            result.duplicates[0],
        )
        self.assertEqual((result.failures, result.renders), ([], 2))
        self.assertEqual(result.seen, {"addons/a/y": {"v1/ConfigMap/ns/c"}})


def comparison(
    differed: dict[str, Any], rendered: set[str] | None = None, seen: dict[str, Any] | None = None
) -> Any:
    if seen is None:
        seen = {
            source: {key for diff in by_env.values() for key in diff}
            for source, by_env in differed.items()
        }
    sources = rendered if rendered is not None else set(differed)
    return rd.Comparison(sources, 1, differed, [], seen=seen)


S, T = "v1/Secret/ns/s", "v1/Secret/ns/t"
KNOWN = {
    "addons/a/x": rd.Known(
        {S: (".data.seed",), T: (".data.ca.crt", ".data.tls.crt")}, "mints seeds", "existingSecret"
    ),
}


class TheVerdict(unittest.TestCase):
    def test_every_difference_listed_passes(self):
        differed = {
            "addons/a/x": {
                "development": {S: [".data.seed"], T: [".data.ca.crt"]},
                "hub": {T: [".data.tls.crt"]},
            }
        }
        self.assertEqual(rd.problems(comparison(differed), KNOWN), [])

    def test_a_listed_object_changing_where_the_record_does_not_say(self):
        differed = {
            "addons/a/x": {
                "development": {
                    S: [".data.seed", ".data.other"],
                    T: [".data.ca.crt", ".data.tls.crt"],
                }
            }
        }
        found = rd.problems(comparison(differed), KNOWN)
        self.assertEqual(len(found), 1)
        self.assertIn(
            f"addons/a/x (development): {S} renders differently each time at .data.other", found[0]
        )

    def test_an_object_the_record_does_not_list(self):
        differed = {
            "addons/a/x": {
                "development": {S: [".data.seed"], "v1/Secret/ns/u": [".data.a", ".data.b"]},
                "hub": {T: [".data.ca.crt", ".data.tls.crt"]},
            }
        }
        found = rd.problems(comparison(differed), KNOWN)
        self.assertEqual(len(found), 1)
        self.assertIn("v1/Secret/ns/u renders differently each time at .data.a, .data.b", found[0])

    def test_a_source_the_record_does_not_name(self):
        differed = {"addons/a/y": {"staging": {S: [".data.seed"]}}}
        found = rd.problems(comparison(differed), {})
        self.assertEqual(len(found), 1)
        self.assertIn(f"addons/a/y (staging): {S} renders differently", found[0])
        self.assertIn("list the path in NONDETERMINISTIC", found[0])

    def test_a_listed_object_that_renders_the_same_every_time(self):
        differed = {"addons/a/x": {"development": {S: [".data.seed"]}}}
        seen = {"addons/a/x": {S, T}}
        found = rd.problems(comparison(differed, seen=seen), KNOWN)
        self.assertEqual(len(found), 1)
        self.assertIn(f"lists {T} under addons/a/x, and it renders identically", found[0])

    def test_a_listed_object_that_no_longer_renders(self):
        differed = {"addons/a/x": {"development": {S: [".data.seed"]}}}
        found = rd.problems(comparison(differed), KNOWN)
        self.assertEqual(len(found), 1)
        self.assertIn(f"lists {T} under addons/a/x, which no longer renders", found[0])

    def test_a_listed_path_no_render_changes(self):
        differed = {"addons/a/x": {"development": {S: [".data.seed"], T: [".data.ca.crt"]}}}
        found = rd.problems(comparison(differed), KNOWN)
        self.assertEqual(
            found,
            [
                f"NONDETERMINISTIC lists .data.tls.crt for {T} under addons/a/x, and no render changes it: remove the path"
            ],
        )

    def test_a_listed_source_that_is_fixed_entirely(self):
        found = rd.problems(comparison({}, rendered={"addons/a/x"}, seen={}), KNOWN)
        self.assertEqual(len(found), 2)
        self.assertTrue(all("no longer renders" in f for f in found))

    def test_a_listed_source_nothing_renders(self):
        found = rd.problems(comparison({}, rendered=set()), KNOWN)
        self.assertEqual(
            found,
            ["NONDETERMINISTIC lists addons/a/x, which nothing here renders: remove the entry"],
        )

    def test_a_render_naming_one_object_twice_is_a_finding(self):
        result = comparison({}, rendered=set())
        result.duplicates.append("addons/a/x (hub): one render names v1/ConfigMap/ns/c twice")
        found = rd.problems(result, {})
        self.assertEqual(found, ["addons/a/x (hub): one render names v1/ConfigMap/ns/c twice"])

    def test_the_report_names_each_known_entry_where_it_differed(self):
        differed = {"addons/a/x": {"hub": {S: [".data.seed"]}}}
        record = {**KNOWN, "addons/a/z": KNOWN["addons/a/x"]}
        _, out = quiet(rd.report, comparison(differed), record)
        self.assertIn("known   addons/a/x (hub)", out)
        self.assertIn(f"{T}: .data.ca.crt, .data.tls.crt", out)
        self.assertIn("why: mints seeds", out)
        self.assertIn("removed by: existingSecret", out)
        self.assertNotIn("addons/a/z", out)


class TheRecordItself(unittest.TestCase):
    def test_every_entry_says_why_and_what_removes_it(self):
        for source, known in rd.NONDETERMINISTIC.items():
            self.assertTrue(known.paths, source)
            self.assertTrue(known.why.strip(), source)
            self.assertTrue(known.removed_by.strip(), source)
            for key, paths in known.paths.items():
                self.assertRegex(
                    key, r"^([a-z0-9.-]+/)?v[0-9a-z]+/[A-Za-z]+/[^/]+(/[^/]+)?$", source
                )
                self.assertTrue(paths, key)
                for path in paths:
                    self.assertTrue(path.startswith("."), path)


class Main(unittest.TestCase):
    def run_main(self, work, result=None):
        with (
            mock.patch.object(rd.gatelib, "require"),
            mock.patch.object(rd, "renderings", return_value=work),
            mock.patch.object(rd, "compare", return_value=result),
        ):
            return quiet(rd.main, [])

    def test_nothing_to_render(self):
        code, out = self.run_main([])
        self.assertEqual(code, rd.gatelib.CANNOT_RUN)
        self.assertIn("nothing was rendered twice", out)

    def test_renders_that_did_not_complete(self):
        failed = rd.Comparison(set(), 0, {}, ["x 1 (development) did not render: boom"])
        code, out = self.run_main([rendering()], failed)
        self.assertEqual(code, rd.gatelib.CANNOT_RUN)
        self.assertIn("did not render: boom", out)

    def test_every_environment_had_nothing_to_render(self):
        code, out = self.run_main([rendering()], rd.Comparison(set(), 0, {}, []))
        self.assertEqual(code, rd.gatelib.CANNOT_RUN)
        self.assertIn("nothing was compared", out)

    def test_a_finding(self):
        differed = {"addons/a/y": {"hub": {S: [".data.seed"]}}}
        code, out = self.run_main([rendering()], comparison(differed))
        self.assertEqual(code, 1)
        self.assertIn(f"FAIL    addons/a/y (hub): {S}", out)

    def test_a_clean_run(self):
        differed = {
            source: {
                "development": {
                    key: [p.replace("[*]", "[0]") for p in paths]
                    for key, paths in known.paths.items()
                }
            }
            for source, known in rd.NONDETERMINISTIC.items()
        }
        code, out = self.run_main([rendering()], comparison(differed))
        self.assertEqual(code, 0)
        self.assertIn("came out the same twice", out)

    def test_a_clean_run_names_what_the_record_lists(self):
        differed = {
            "addons/a/x": {"development": {S: [".data.seed"], T: [".data.ca.crt", ".data.tls.crt"]}}
        }
        with mock.patch.object(rd, "NONDETERMINISTIC", KNOWN):
            code, out = self.run_main([rendering()], comparison(differed))
        self.assertEqual(code, 0)
        self.assertIn(
            "came out the same twice, but at the paths NONDETERMINISTIC lists in 2 object(s).", out
        )

    def test_a_clean_run_with_nothing_listed_says_so_plainly(self):
        with mock.patch.object(rd, "NONDETERMINISTIC", {}):
            code, out = self.run_main([rendering()], comparison({}))
        self.assertEqual(code, 0)
        self.assertIn("came out the same twice.", out)
        self.assertNotIn("NONDETERMINISTIC lists in", out)

    def test_a_missing_tool_cannot_run(self):
        with (
            mock.patch.object(rd.gatelib.shutil, "which", return_value=None),
            self.assertRaises(SystemExit) as raised,
        ):
            quiet(rd.main)
        self.assertEqual(raised.exception.code, rd.gatelib.CANNOT_RUN)


if __name__ == "__main__":
    unittest.main()
