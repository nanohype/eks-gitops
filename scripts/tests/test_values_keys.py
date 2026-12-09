"""Unit tests for the values-keys gate.

The gate's own failure mode is a FALSE PASS: a key certified as one its chart
reads when nothing reads it. That happens three ways, and these concentrate on
them. The chart is read as declaring a key it does not: a schema construct
followed too far, a subchart's values credited to the wrong key. A probe is read
as having changed the render when it changed nothing. Or a key, or an entry in
UNREAD, drops out of the verdict on its way to the report.

No chart is fetched and nothing is rendered for real: every chart here is
written into an archive by hand, and `helm template` is a stand-in that renders
what each test says the chart reads.
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import tarfile
import tempfile
import unittest
from collections.abc import Callable
from typing import Any
from unittest import mock

import yaml
from gateloader import load

gate = load("check-values-keys")

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


def quiet(fn, *args, **kwargs):
    """Call `fn` with its stdout swallowed; (result, stdout)."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        result = fn(*args, **kwargs)
    return result, out.getvalue()


def archive(files: dict[str, str | bytes], directories: tuple[str, ...] = ()) -> bytes:
    """A gzipped tar holding `files`, by path, and empty `directories`."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name in directories:
            info = tarfile.TarInfo(name)
            info.type = tarfile.DIRTYPE
            tar.addfile(info)
        for name, content in files.items():
            data = content.encode() if isinstance(content, str) else content
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def unit(path: str = "addons/x/c", chart: str = "c", version: str = "1.0.0") -> Any:
    return gate.ra.Unit(
        appset="a.yaml", chart=chart, version=version, repo="https://charts.example", path=path
    )


class TheKeysAValuesMapSets(unittest.TestCase):
    def test_a_leaf_is_a_value_that_is_not_a_map(self):
        values = {"a": {"b": 1, "c": [1, 2]}, "d": "x"}
        self.assertEqual(list(gate.leaves(values)), [("a", "b"), ("a", "c"), ("d",)])

    def test_an_empty_map_is_a_leaf_and_null_is_one_too(self):
        self.assertEqual(list(gate.leaves({"a": {}, "b": None})), [("a",), ("b",)])

    def test_a_key_that_is_not_a_string_is_named_as_one(self):
        self.assertEqual(list(gate.leaves({1: "x"})), [("1",)])

    def test_has_counts_a_null_value_as_set(self):
        self.assertTrue(gate.has({"a": {"b": None}}, ("a", "b")))

    def test_has_misses_a_key_and_a_path_through_a_value_that_is_not_a_map(self):
        self.assertFalse(gate.has({"a": {}}, ("a", "b")))
        self.assertFalse(gate.has({"a": "x"}, ("a", "b")))

    def test_spell_dots_the_path_and_quotes_a_part_that_holds_a_dot(self):
        self.assertEqual(gate.spell(("a", "b")), "a.b")
        self.assertEqual(
            gate.spell(("opencost", "podAnnotations", "prometheus.io/scrape")),
            'opencost.podAnnotations["prometheus.io/scrape"]',
        )
        self.assertEqual(gate.spell(("a.b", "c")), '["a.b"].c')

    def test_an_overlay_sets_the_one_path(self):
        self.assertEqual(gate.overlay(("a", "b"), None), {"a": {"b": None}})
        self.assertEqual(gate.overlay(("a",), gate.SENTINEL), {"a": gate.SENTINEL})


class WhatASchemaDeclares(unittest.TestCase):
    SCHEMA = {
        "$defs": {"res": {"properties": {"limits": {"type": "object"}}}, "a/b~c": {"x": 1}},
        "properties": {
            "resources": {"$ref": "#/$defs/res"},
            "mode": {"allOf": [{"properties": {"one": {}}}], "anyOf": "not a list"},
            "pick": {
                "oneOf": [{"properties": {"two": {}}}],
                "anyOf": [{"properties": {"three": {}}}],
            },
            "gated": {"if": {"properties": {"on": {}}}, "then": {"properties": {"four": {}}}},
            "other": {"else": {"properties": {"five": {}}}},
            "open": {"type": "object", "additionalProperties": {"type": "string"}},
            "loop": {"$ref": "#/properties/loop", "properties": {"six": {}}},
            "away": {"$ref": "https://example.com/schema.json"},
        },
    }

    def declares(self, *path):
        return gate.schema_declares(self.SCHEMA, path)

    def test_properties_at_every_step(self):
        self.assertTrue(self.declares("resources"))
        self.assertTrue(self.declares("resources", "limits"))
        self.assertFalse(self.declares("resources", "requests"))
        self.assertFalse(self.declares("missing"))

    def test_every_combinator_branch_and_both_arms_of_a_condition(self):
        for path in (
            ("mode", "one"),
            ("pick", "two"),
            ("pick", "three"),
            ("gated", "on"),
            ("gated", "four"),
            ("other", "five"),
        ):
            with self.subTest(path=path):
                self.assertTrue(self.declares(*path))

    def test_an_open_object_declares_none_of_the_keys_it_admits(self):
        self.assertTrue(self.declares("open"))
        self.assertFalse(self.declares("open", "anything"))

    def test_a_ref_to_itself_is_followed_once(self):
        self.assertTrue(self.declares("loop", "six"))
        self.assertFalse(self.declares("loop", "seven"))

    def test_a_ref_elsewhere_declares_nothing(self):
        self.assertFalse(self.declares("away", "x"))

    def test_no_schema_declares_nothing(self):
        self.assertFalse(gate.schema_declares(None, ("a",)))

    def test_resolve_follows_a_local_pointer_and_its_escapes(self):
        self.assertIs(gate.resolve(self.SCHEMA, "#"), self.SCHEMA)
        self.assertEqual(gate.resolve(self.SCHEMA, "#/$defs/a~1b~0c"), {"x": 1})
        self.assertIsNone(gate.resolve(self.SCHEMA, "#/$defs/missing"))
        self.assertIsNone(gate.resolve(self.SCHEMA, "#/$defs/a~1b~0c/x/y"))

    def test_resolve_follows_no_pointer_into_another_document(self):
        """A pointer into another document names nothing in this one, even where
        this one has the same path."""
        self.assertIsNone(gate.resolve(self.SCHEMA, "other.json#/$defs"))


class WhatAChartDeclares(unittest.TestCase):
    SUB = gate.Chart("sub", {"enabled": True, "global": {"region": "x"}})
    CHART = gate.Chart(
        "top",
        {"replicas": 1, "image": {"tag": None}},
        {"properties": {"extra": {"properties": {"deep": {}}}}},
        {"alias": SUB},
    )

    def test_its_values_and_its_schema(self):
        self.assertTrue(self.CHART.declares(("image", "tag")))
        self.assertTrue(self.CHART.declares(("extra", "deep")))
        self.assertFalse(self.CHART.declares(("image", "repository")))

    def test_a_subchart_declares_under_the_key_its_values_are_passed_under(self):
        self.assertTrue(self.CHART.declares(("alias",)))
        self.assertTrue(self.CHART.declares(("alias", "enabled")))
        self.assertFalse(self.CHART.declares(("alias", "missing")))
        self.assertFalse(self.CHART.declares(("sub", "enabled")))

    def test_a_global_any_subchart_declares_is_declared(self):
        self.assertTrue(self.CHART.declares(("global", "region")))
        self.assertFalse(self.CHART.declares(("global", "zone")))


class ReadingAChartArchive(unittest.TestCase):
    def test_archive_files_holds_the_files_and_not_the_directories(self):
        data = archive({"c/values.yaml": "a: 1\n"}, directories=("c", "c/templates"))
        self.assertEqual(gate.archive_files(data), {"c/values.yaml": b"a: 1\n"})

    def test_chart_files_drops_the_first_part_of_every_path_as_helm_does(self):
        data = archive({"c/values.yaml": "a: 1\n", "c/charts/s/Chart.yaml": "", "README": "x"})
        self.assertEqual(
            gate.chart_files(data), {"values.yaml": b"a: 1\n", "charts/s/Chart.yaml": b""}
        )

    def test_a_chart_with_its_schema_and_subcharts_by_alias_by_name_and_unlisted(self):
        packed = archive({"packed/Chart.yaml": "name: packed\n", "packed/values.yaml": "p: 1\n"})
        files = {
            "Chart.yaml": yaml.safe_dump(
                {
                    "name": "top",
                    "dependencies": [
                        {"name": "dir", "alias": "renamed"},
                        {"name": "packed"},
                        {"name": "absent"},
                    ],
                }
            ).encode(),
            "values.yaml": b"replicas: 1\n",
            "values.schema.json": b'{"properties": {"schemaOnly": {}}}',
            "charts/dir/Chart.yaml": b"name: dir\n",
            "charts/dir/values.yaml": b"d: 1\n",
            "charts/packed-1.0.0.tgz": packed,
            "charts/loose/Chart.yaml": b"name: loose\n",
            "charts/loose/values.yaml": b"l: 1\n",
        }
        chart = gate.load_chart(files)
        self.assertEqual(chart.name, "top")
        self.assertEqual(sorted(chart.subcharts), ["loose", "packed", "renamed"])
        for path in (
            ("replicas",),
            ("schemaOnly",),
            ("renamed", "d"),
            ("packed", "p"),
            ("loose", "l"),
        ):
            with self.subTest(path=path):
                self.assertTrue(chart.declares(path))
        self.assertFalse(chart.declares(("dir", "d")))

    def test_a_chart_with_no_name_no_values_and_no_schema(self):
        files = {
            "charts/unnamed/values.yaml": b"u: 1\n",
            "charts/unnamed-0.1.0.tgz": archive({"x/values.yaml": "v: 1\n"}),
        }
        chart = gate.load_chart(files)
        self.assertEqual((chart.name, chart.values, chart.schema), ("", {}, None))
        self.assertEqual(sorted(chart.subcharts), ["charts/unnamed-0.1.0.tgz", "unnamed"])


class ComparingRenders(unittest.TestCase):
    PLAIN = "kind: ConfigMap\ndata:\n  a: '1'\n  seed: s1\n  list: [1, {b: 2}]\n  empty: {}\n"

    def test_flatten_reads_every_document_to_its_values(self):
        flat = gate.flatten(self.PLAIN + "---\n---\nkind: Secret\n")
        self.assertEqual(
            flat,
            {
                "[0].kind": "ConfigMap",
                "[0].data.a": "1",
                "[0].data.seed": "s1",
                "[0].data.list[0]": 1,
                "[0].data.list[1].b": 2,
                "[0].data.empty": {},
                "[1].kind": "Secret",
            },
        )

    def test_a_render_the_chart_refuses_was_read(self):
        self.assertTrue(gate.differs(self.PLAIN, self.PLAIN, (False, "boom", "")))

    def test_a_chart_that_renders_the_same_twice_is_compared_whole(self):
        self.assertFalse(gate.differs(self.PLAIN, self.PLAIN, (True, "rendered", self.PLAIN)))
        changed = self.PLAIN.replace("a: '1'", "a: '2'")
        self.assertTrue(gate.differs(self.PLAIN, self.PLAIN, (True, "rendered", changed)))

    def test_what_a_chart_generates_each_render_is_left_out(self):
        again = self.PLAIN.replace("s1", "s2")
        probe = self.PLAIN.replace("s1", "s3")
        self.assertFalse(gate.differs(self.PLAIN, again, (True, "rendered", probe)))
        changed = probe.replace("a: '1'", "a: '2'")
        self.assertTrue(gate.differs(self.PLAIN, again, (True, "rendered", changed)))
        added = probe + "---\nkind: Secret\n"
        self.assertTrue(gate.differs(self.PLAIN, again, (True, "rendered", added)))


class Refused(Exception):
    """What a stand-in chart raises for values it cannot render."""


def merged(files) -> dict:
    """What helm makes of `files`: each over the ones before, maps merged."""

    def merge(a: Any, b: Any) -> Any:
        if isinstance(a, dict) and isinstance(b, dict):
            return {**a, **{k: merge(a.get(k), v) if k in a else v for k, v in b.items()}}
        return b

    out: dict = {}
    for f in files:
        out = merge(out, yaml.safe_load(pathlib.Path(f).read_text()) or {})
    return out


class Fleet:
    """Stand-ins for render-addons' renders of one unit, over values files
    written to a temporary directory: `chart` maps what helm merges to a
    manifest, or raises Refused."""

    def __init__(
        self,
        tmp: pathlib.Path,
        chart: Callable[[dict], str],
        envs: dict[str, str],
        base: str | None = None,
    ):
        self.chart = chart
        self.envs = {}
        for env, text in envs.items():
            (tmp / f"values-{env}.yaml").write_text(text)
            self.envs[env] = tmp / f"values-{env}.yaml"
        self.base = None
        if base is not None:
            self.base = tmp / "values.yaml"
            self.base.write_text(base)
        self.renders: list[list[pathlib.Path]] = []
        self.probes: list[dict] = []

    def values_files(self, _unit, env):
        return [f for f in (self.base, self.envs[env]) if f is not None]

    def template(self, unit, env):
        if env not in self.envs:
            return (True, "no env delta", "")
        return self.helm_template(unit, self.values_files(unit, env))

    def helm_template(self, _unit, files):
        files = list(files)
        self.renders.append(files)
        if len(files) > len([f for f in (self.base,) if f is not None]) + 1:
            self.probes.append(yaml.safe_load(files[-1].read_text()))
        try:
            return (True, "rendered", self.chart(merged(files)))
        except Refused as exc:
            return (False, str(exc), "")

    def patched(self):
        return mock.patch.multiple(
            gate.ra,
            template=self.template,
            values_files=self.values_files,
            helm_template=self.helm_template,
        )


def printing(*paths: tuple[str, ...]) -> Callable[[dict], str]:
    """A chart that prints the values at `paths`, and reads nothing else."""

    def render(values: dict) -> str:
        data = {}
        for path in paths:
            node: Any = values
            for part in path:
                node = node.get(part) if isinstance(node, dict) else None
            data[".".join(path)] = repr(node)
        return yaml.safe_dump({"kind": "ConfigMap", "data": data})

    return render


class ProbingAUnit(unittest.TestCase):
    CHART = gate.Chart("c", {"replicas": 1, "resources": {}})

    def probe(self, chart, envs, base=None, declared=None):
        with tempfile.TemporaryDirectory() as tmp:
            fleet = Fleet(pathlib.Path(tmp), chart, envs, base)
            probed = gate.Probed("c 1.0.0")
            with fleet.patched():
                gate.probe_unit(unit(), declared or self.CHART, probed)
        return probed, fleet

    def test_an_environment_with_no_values_is_not_rendered(self):
        probed, fleet = self.probe(printing(("replicas",)), {"staging": "replicas: 2\n"})
        self.assertEqual(len(fleet.renders), 1)
        self.assertEqual(probed.renders, 1)
        self.assertEqual(probed.declared, {("replicas",)})
        self.assertEqual(probed.set_in, {})

    def test_a_key_printed_is_read_by_the_null_probe_alone(self):
        probed, fleet = self.probe(
            printing(("controller", "cpu")), {"staging": "controller: {cpu: 1}\n"}
        )
        self.assertEqual(probed.read, {("controller", "cpu")})
        self.assertEqual(fleet.probes, [{"controller": {"cpu": None}}])
        self.assertEqual(probed.anchors, {("controller", "cpu"): ("controller",)})
        self.assertEqual(probed.renders, 3)

    def test_a_false_key_tested_is_read_by_the_sentinel(self):
        def chart(values):
            return "kind: ConfigMap\n" + ("data: {on: x}\n" if values.get("flag") else "")

        probed, fleet = self.probe(chart, {"staging": "flag: false\n"})
        self.assertEqual(probed.read, {("flag",)})
        self.assertEqual(fleet.probes, [{"flag": None}, {"flag": gate.SENTINEL}])

    def test_a_key_the_chart_refuses_a_probe_of_is_read(self):
        def chart(values):
            if values.get("count") is None:
                raise Refused("count is required")
            return "kind: ConfigMap\n"

        probed, _ = self.probe(chart, {"staging": "count: 3\n"})
        self.assertEqual(probed.read, {("count",)})

    def test_a_key_no_probe_changes_is_unread_in_every_environment_that_sets_it(self):
        probed, fleet = self.probe(
            printing(("replicas",)),
            {"development": "", "staging": "replicas: 2\n"},
            base="resources: {cpu: 1}\nreplicas: 1\n",
        )
        self.assertEqual(probed.set_in, {("resources", "cpu"): {"development", "staging"}})
        self.assertEqual(probed.read, set())
        self.assertEqual(probed.anchors, {("resources", "cpu"): ("resources", "cpu")})
        self.assertEqual(len(fleet.probes), 4)

    def test_a_key_read_in_one_environment_is_not_probed_again(self):
        def chart(values):
            return yaml.safe_dump({"kind": "ConfigMap", "data": {"x": repr(values.get("x"))}})

        probed, fleet = self.probe(chart, {"development": "x: 1\n", "staging": "x: 2\n"})
        self.assertEqual(probed.read, {("x",)})
        self.assertEqual(probed.set_in, {("x",): {"development", "staging"}})
        self.assertEqual(len(fleet.probes), 1)
        self.assertEqual(len(fleet.renders), 4)

    def test_a_render_of_the_values_alone_that_fails_cannot_be_judged(self):
        def chart(_values):
            raise Refused("boom")

        with self.assertRaisesRegex(
            gate.CannotJudge, r"addons/x/c \(staging\) does not render: boom"
        ):
            self.probe(chart, {"staging": "x: 1\n"})

    def test_a_render_that_completes_once_and_not_again_cannot_be_judged(self):
        calls = iter([True, False])

        def chart(_values):
            if not next(calls):
                raise Refused("flaked")
            return "kind: ConfigMap\n"

        with self.assertRaisesRegex(gate.CannotJudge, r"rendered once and then did not: flaked"):
            self.probe(chart, {"staging": "x: 1\n"})

    def test_a_values_file_of_comments_alone_sets_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            comments = pathlib.Path(tmp) / "c.yaml"
            comments.write_text("# nothing\n")
            listing = pathlib.Path(tmp) / "l.yaml"
            listing.write_text("- a\n")
            self.assertEqual(gate.values_of(comments), {})
            self.assertEqual(gate.values_of(listing), {})

    def test_render_with_writes_the_overlay_after_the_values_files(self):
        seen = []

        def helm_template(_unit, files):
            seen.append([files[0], yaml.safe_load(files[-1].read_text())])
            return (True, "rendered", "")

        values = pathlib.Path("values.yaml")
        with mock.patch.object(gate.ra, "helm_template", helm_template):
            gate.render_with(unit(), [values], ("a", "b"), None)
        self.assertEqual(seen, [[values, {"a": {"b": None}}]])


def probed(**kw) -> Any:
    out = gate.Probed("c 1.0.0")
    for name, value in kw.items():
        setattr(out, name, value)
    return out


ENVS = {"development", "staging"}
ENTRY = gate.Unread(why="w", removed_by="r")


class TheVerdict(unittest.TestCase):
    def test_keys_under_one_undeclared_path_are_reported_as_it_when_none_is_read(self):
        result = probed(
            set_in={("resources", "limits"): ENVS, ("resources", "requests"): {"hub"}},
            anchors={
                ("resources", "limits"): ("resources",),
                ("resources", "requests"): ("resources",),
            },
        )
        problems, listed = gate.findings({"addons/x/c": result}, {})
        self.assertEqual(listed, [])
        self.assertEqual(len(problems), 1)
        self.assertIn(
            "addons/x/c: resources is set in development, hub, staging, and c 1.0.0 neither "
            "declares nor reads it",
            problems[0],
        )

    def test_keys_under_a_path_partly_read_are_reported_one_by_one(self):
        result = probed(
            set_in={("a", "x"): ENVS, ("a", "y"): ENVS, ("a", "z"): ENVS},
            anchors={("a", "x"): ("a",), ("a", "y"): ("a",), ("a", "z"): ("a",)},
            read={("a", "y")},
        )
        problems, _ = gate.findings({"addons/x/c": result}, {})
        self.assertEqual(
            [p.split(" is set")[0] for p in problems], ["addons/x/c: a.x", "addons/x/c: a.z"]
        )

    def test_a_listed_key_that_is_still_unread_is_listed_and_passes(self):
        result = probed(set_in={("features",): ENVS}, anchors={("features",): ("features",)})
        problems, listed = gate.findings(
            {"addons/x/c": result}, {"addons/x/c": {"features": ENTRY}}
        )
        self.assertEqual((problems, listed), ([], [("addons/x/c", "features")]))

    def test_an_entry_whose_key_the_chart_reads_now(self):
        result = probed(set_in={("a", "b"): ENVS}, anchors={("a", "b"): ("a",)}, read={("a", "b")})
        for name in ("a.b", "a"):
            with self.subTest(name=name):
                problems, _ = gate.findings({"addons/x/c": result}, {"addons/x/c": {name: ENTRY}})
                self.assertEqual(
                    problems,
                    [
                        f"UNREAD lists {name} under addons/x/c, and the chart reads it now: remove the entry"
                    ],
                )

    def test_an_entry_whose_key_the_chart_declares_now(self):
        result = probed(declared={("features",)})
        problems, _ = gate.findings({"addons/x/c": result}, {"addons/x/c": {"features": ENTRY}})
        self.assertEqual(
            problems,
            [
                "UNREAD lists features under addons/x/c, and the chart declares it now: remove the entry"
            ],
        )

    def test_an_entry_no_values_file_sets(self):
        problems, _ = gate.findings({"addons/x/c": probed()}, {"addons/x/c": {"gone": ENTRY}})
        self.assertEqual(
            problems,
            ["UNREAD lists gone under addons/x/c, which no values file sets: remove the entry"],
        )

    def test_an_entry_for_an_addon_nothing_renders(self):
        problems, _ = gate.findings({}, {"addons/x/gone": {"k": ENTRY}})
        self.assertEqual(
            problems, ["UNREAD lists addons/x/gone, which no Helm unit renders: remove the entry"]
        )


class TheRecordItself(unittest.TestCase):
    def test_every_entry_names_an_addon_here_and_says_why_and_what_removes_it(self):
        for source, entries in gate.UNREAD.items():
            self.assertTrue((ROOT / source).is_dir(), source)
            for name, entry in entries.items():
                with self.subTest(source=source, name=name):
                    self.assertTrue(entry.why.strip())
                    self.assertTrue(entry.removed_by.strip())


class Main(unittest.TestCase):
    def run_main(self, units, archive_bytes=None, probe=None):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "c-1.0.0.tgz"
            path.write_bytes(
                archive_bytes
                if archive_bytes is not None
                else archive({"c/Chart.yaml": "name: c\n"})
            )
            fetch = mock.Mock(return_value=path)
            with (
                mock.patch.object(gate.gatelib, "require"),
                mock.patch.object(gate.ra, "discover", return_value=units),
                mock.patch.object(gate.gatelib, "chart_archive_or_exit", fetch),
                mock.patch.object(gate, "probe_unit", probe or mock.Mock()),
            ):
                code, out = quiet(gate.main, [])
        return code, out, fetch

    def test_no_unit_to_probe(self):
        code, out, _ = self.run_main([])
        self.assertEqual(code, gate.gatelib.CANNOT_RUN)
        self.assertIn("no ApplicationSet names a Helm chart", out)

    def test_a_skipped_chart_is_no_unit(self):
        with mock.patch.object(gate.ra, "SKIP_CHARTS", {"c": "why"}):
            code, _, fetch = self.run_main([unit()])
        self.assertEqual(code, gate.gatelib.CANNOT_RUN)
        fetch.assert_not_called()

    def test_a_chart_archive_that_cannot_be_read(self):
        code, out, _ = self.run_main([unit()], archive_bytes=b"not a tar")
        self.assertEqual(code, gate.gatelib.CANNOT_RUN)
        self.assertIn("c 1.0.0: its archive cannot be read", out)

    def test_a_render_the_probes_are_compared_to_that_did_not_complete(self):
        probe = mock.Mock(
            side_effect=gate.CannotJudge("addons/x/c (staging) does not render: boom")
        )
        code, out, _ = self.run_main([unit()], probe=probe)
        self.assertEqual(code, gate.gatelib.CANNOT_RUN)
        self.assertIn("  addons/x/c (staging) does not render: boom", out)

    def test_a_finding_fails_and_names_the_key(self):
        def probe(_unit, _chart, result):
            result.set_in[("resources",)] = {"staging"}
            result.anchors[("resources",)] = ("resources",)

        with mock.patch.object(gate, "UNREAD", {}):
            code, out, _ = self.run_main([unit()], probe=probe)
        self.assertEqual(code, 1)
        self.assertIn("FAIL    addons/x/c: resources is set in staging", out)

    def test_a_clean_run_names_what_it_held_and_what_unread_lists(self):
        def probe(_unit, _chart, result):
            result.declared |= {("replicas",)}
            result.set_in[("a",)] = {"staging"}
            result.anchors[("a",)] = ("a",)
            result.read.add(("a",))
            result.set_in[("features",)] = {"staging"}
            result.anchors[("features",)] = ("features",)
            result.renders += 4

        units = [unit(), unit(path="addons/x/d")]
        record = {"addons/x/c": {"features": ENTRY}, "addons/x/d": {"features": ENTRY}}
        with mock.patch.object(gate, "UNREAD", record):
            code, out, fetch = self.run_main(units, probe=probe)
        self.assertEqual(code, 0)
        fetch.assert_called_once_with("https://charts.example", "c", "1.0.0")
        self.assertIn(
            "unread  addons/x/c: features\n            why: w\n            removed by: r", out
        )
        self.assertIn(
            "6 key(s) in 2 addon(s), 2 declared, 2 read, 2 listed in UNREAD (8 renders)", out
        )


if __name__ == "__main__":
    unittest.main()
