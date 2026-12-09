#!/usr/bin/env python3
"""check-values-keys.py — every key an addon's values set is one its chart reads.

WHY THIS EXISTS

A chart reads what it wants from its values and leaves the rest. `helm template`
refuses a key only where the chart's values.schema.json forbids it, and most of
the charts this catalog pins ship no schema, or one that leaves an object open.
So a key written where the chart does not look renders clean: a resources block
one level above the component that reads it, a feature flag outside the section
the chart reads flags from, a key a chart bump renamed. Every gate that reads the
render passes it, because the render is valid. It is only not what the values
say. When this gate was written, sixteen keys in seven addons were like that:
pods ran with the chart's resources rather than the catalog's, the scanners a
comment said were enabled were enabled by the chart's defaults alone, and one
exporter the dashboards read was never scraped.

render-addons.py cannot see it: a render shows what the values produced, not
what the chart left unread.

WHAT THIS ASSERTS

For every Helm unit render-addons.py derives from the ApplicationSets, in every
environment it has values for, every key the base and the environment's values
files set is one of:

  - declared by the pinned chart: its values.yaml has the key's path, or its
    values.schema.json lists it among an object's properties, through $ref,
    allOf, anyOf, oneOf and if/then/else. A subchart declares what it declares
    under the key its parent passes it values under, its alias or its name, and
    a global any chart in the archive declares is declared;
  - read by it: the chart renders something else, or refuses to render, with
    the key set to null, or set to SENTINEL, a string no chart can be expecting.
    Null is what a template that prints the key, or tests whether it is set,
    renders differently; the sentinel is what one testing a false or empty
    value does.

A key is a leaf of the values: a value that is not a map, or an empty map. The
keys under the first path above them the chart does not declare are reported as
that path when none of them is read.

A key that is neither, in every environment that sets it, fails, unless UNREAD
lists it with why it stays and what removes it. A listed key the chart declares
or reads, or that no values file sets, fails too, so an entry leaves with the
change that fixes it.

WHAT THIS DOES NOT ESTABLISH

A declared key is not probed. A chart's values.yaml names keys it reads only
while another key turns their feature on, so a declared key can configure
nothing in this catalog and pass.

A key the chart reads only for whether it is present, never for its value,
renders the same null as set, and so does a string compared to a fixed value it
does not equal. Both read as unread here. Each renders as if it were absent, so
the finding still names a key that changes nothing, but the remedy can be to
delete it rather than to move it.

Only the values files are probed. What an ApplicationSet passes the chart
itself, its parameters and valuesObject, is not.

    scripts/check-values-keys.py
"""

from __future__ import annotations

import importlib.util
import io
import json
import pathlib
import sys
import tarfile
import tempfile
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any

import gatelib
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _load(name: str, file: str) -> ModuleType:
    """A sibling gate, loaded by path: its file name is hyphenated."""
    path = pathlib.Path(__file__).resolve().parent / file
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader, f"{path} is not loadable as a module"
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # a dataclass resolves its annotations here
    spec.loader.exec_module(module)
    return module


ra = _load("render_addons", "render-addons.py")

Path = tuple[str, ...]
Rendered = tuple[bool, str, str]  # (ok, message, manifest), as render-addons.template returns

# What a key is set to when null renders the same as its value: truthy, which a
# false or empty value is not, and equal to nothing a chart compares a value to.
SENTINEL = "check-values-keys-probe"


@dataclass(frozen=True)
class Unread:
    """A key its chart does not read, kept anyway: why, and what takes it out."""

    why: str
    removed_by: str


# Keyed on the addon directory, then on the key as this gate spells it.
UNREAD: dict[str, dict[str, Unread]] = {
    "addons/operations/velero": {
        "features": Unread(
            why=(
                "EnableCSI turns on Velero's CSI snapshots, which the chart reads at "
                "configuration.features. A CSI snapshot is taken through the "
                "snapshot.storage.k8s.io API, with a VolumeSnapshotClass for the volume's "
                "driver labelled velero.io/csi-volumesnapshot-class, and the catalog "
                "installs neither, so the key cannot move on its own."
            ),
            removed_by=(
                "the change that moves it to configuration.features together with the "
                "snapshot API and that VolumeSnapshotClass"
            ),
        ),
    },
}


def has(values: Any, path: Path) -> bool:
    """Whether `values` holds `path`, null included."""
    for part in path:
        if not isinstance(values, dict) or part not in values:
            return False
        values = values[part]
    return True


def leaves(values: Mapping[Any, Any], above: Path = ()) -> Iterator[Path]:
    """Every key `values` sets: each path to a value that is not a map, or to an
    empty one."""
    for name, value in values.items():
        path = (*above, str(name))
        if isinstance(value, dict) and value:
            yield from leaves(value, path)
        else:
            yield path


def spell(path: Path) -> str:
    """A key as this gate names it: dotted, with a part that holds a dot quoted."""
    out = ""
    for part in path:
        if "." in part:
            out += f'["{part}"]'
        else:
            out += f".{part}" if out else part
    return out


def overlay(path: Path, value: Any) -> dict[str, Any]:
    """A values map that sets `path` to `value` and nothing else."""
    out: Any = value
    for part in reversed(path):
        out = {part: out}
    return out


# --- what a chart declares ----------------------------------------------------


def resolve(schema: Any, ref: str) -> Any:
    """The subschema a $ref inside `schema` names, or None for one elsewhere."""
    if not ref.startswith("#"):
        return None
    node = schema
    for token in ref[1:].split("/")[1:]:
        token = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or token not in node:
            return None
        node = node[token]
    return node


def alongside(schema: Any, node: Any) -> Iterator[dict[str, Any]]:
    """`node` and every subschema that applies to the same value: what its $ref
    names, and each branch of its allOf, anyOf, oneOf and if/then/else."""
    pending = [node]
    seen: set[int] = set()
    while pending:
        current = pending.pop()
        if not isinstance(current, dict) or id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        ref = current.get("$ref")
        if isinstance(ref, str):
            pending.append(resolve(schema, ref))
        for combinator in ("allOf", "anyOf", "oneOf"):
            branches = current.get(combinator)
            if isinstance(branches, list):
                pending.extend(branches)
        pending.extend(current[branch] for branch in ("if", "then", "else") if branch in current)


def schema_declares(schema: Any, path: Path) -> bool:
    """Whether `schema` lists `path` among an object's properties at every step."""
    nodes = [schema]
    for part in path:
        nodes = [
            properties[part]
            for node in nodes
            for sub in alongside(schema, node)
            if isinstance(properties := sub.get("properties"), dict) and part in properties
        ]
        if not nodes:
            return False
    return True


@dataclass
class Chart:
    """What one chart declares: its values.yaml, its schema, and each subchart
    under the key its values are passed to the subchart under."""

    name: str
    values: Any
    schema: Any = None
    subcharts: dict[str, Chart] = field(default_factory=dict)

    def declares(self, path: Path) -> bool:
        if has(self.values, path) or schema_declares(self.schema, path):
            return True
        head, rest = path[0], path[1:]
        if head == "global":
            return any(sub.declares(path) for sub in self.subcharts.values())
        sub = self.subcharts.get(head)
        return sub is not None and (not rest or sub.declares(rest))


def archive_files(data: bytes) -> dict[str, bytes]:
    """Every file in a chart archive, by its path in the archive."""
    out = {}
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for member in tar.getmembers():
            if member.isfile():
                extracted = tar.extractfile(member)
                assert extracted is not None, f"{member.name} is a file with no content"
                out[member.name] = extracted.read()
    return out


def within(files: Mapping[str, bytes], directory: str) -> dict[str, bytes]:
    """The files under `directory`, by their path inside it."""
    prefix = f"{directory}/"
    return {name[len(prefix) :]: data for name, data in files.items() if name.startswith(prefix)}


def load_chart(files: Mapping[str, bytes]) -> Chart:
    """The chart whose files, by their path in its directory, are `files`, with
    every subchart it carries: each directory under charts/, and each archive."""
    meta = yaml.safe_load(files.get("Chart.yaml", b"")) or {}
    values = yaml.safe_load(files.get("values.yaml", b"")) or {}
    schema_text = files.get("values.schema.json")
    schema = json.loads(schema_text) if schema_text is not None else None

    found: dict[str, Chart] = {}
    for name, data in sorted(files.items()):
        if name.startswith("charts/") and name.count("/") == 1 and name.endswith(".tgz"):
            sub = load_chart(chart_files(data))
            found[sub.name or name] = sub
    directories = {
        name.split("/")[1] for name in files if name.startswith("charts/") and name.count("/") >= 2
    }
    for directory in sorted(directories):
        sub = load_chart(within(files, f"charts/{directory}"))
        found[sub.name or directory] = sub

    # Helm passes a subchart the values under its dependency's alias, or its name.
    subcharts: dict[str, Chart] = {}
    dependencies = meta.get("dependencies") or []
    for dependency in dependencies:
        if dependency.get("name") in found:
            subcharts[dependency.get("alias") or dependency["name"]] = found[dependency["name"]]
    named = {dependency.get("name") for dependency in dependencies}
    subcharts.update({name: sub for name, sub in found.items() if name not in named})
    return Chart(str(meta.get("name") or ""), values, schema, subcharts)


def chart_files(data: bytes) -> dict[str, bytes]:
    """The files of the chart an archive holds, by their path in its directory:
    each path with its first part dropped, as Helm's archive loader reads them."""
    return {
        name.split("/", 1)[1]: data for name, data in archive_files(data).items() if "/" in name
    }


# --- what a chart reads -------------------------------------------------------


def flatten(manifest: str) -> dict[str, Any]:
    """Every value in a rendered stream, by document and path."""
    out: dict[str, Any] = {}

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict) and node:
            for name, value in node.items():
                walk(value, f"{path}.{name}")
        elif isinstance(node, list) and node:
            for index, value in enumerate(node):
                walk(value, f"{path}[{index}]")
        else:
            out[path] = node

    docs = [doc for doc in yaml.load_all(manifest, Loader=ra._ManifestLoader) if doc is not None]
    for index, doc in enumerate(docs):
        walk(doc, f"[{index}]")
    return out


def differs(plain: str, again: str, probed: Rendered) -> bool:
    """Whether a probe rendered something other than the values alone did.

    `plain` and `again` are two renders of the values alone. Where they differ
    the chart generates something on every render, and those paths are left out
    of the comparison. A probe the chart refuses to render was read."""
    ok, _, manifest = probed
    if not ok:
        return True
    if plain == again:
        return manifest != plain
    first, second, probe = flatten(plain), flatten(again), flatten(manifest)
    generated = {
        path for path in first.keys() | second.keys() if first.get(path) != second.get(path)
    }
    return any(
        first.get(path) != probe.get(path) for path in (first.keys() | probe.keys()) - generated
    )


def render_with(unit: Any, files: Sequence[pathlib.Path], key: Path, value: Any) -> Rendered:
    """`unit` rendered from `files` with `key` set to `value` over them."""
    with tempfile.TemporaryDirectory(prefix="values-keys-") as tmp:
        probe = pathlib.Path(tmp) / "probe.yaml"
        probe.write_text(yaml.safe_dump(overlay(key, value)))
        return ra.helm_template(unit, [*files, probe])


class CannotJudge(Exception):
    """A render the probes are compared to did not complete."""


@dataclass
class Probed:
    """What probing every unit rendered from one addon directory showed."""

    # The chart and version, as a reader names them.
    chart: str
    # Each key the chart does not declare, and the environments whose values set it.
    set_in: dict[Path, set[str]] = field(default_factory=dict)
    # The first path above each of those keys, the key included, the chart does not declare.
    anchors: dict[Path, Path] = field(default_factory=dict)
    # Those keys a probe changed the render of.
    read: set[Path] = field(default_factory=set)
    declared: set[Path] = field(default_factory=set)
    renders: int = 0


def values_of(path: pathlib.Path) -> dict[str, Any]:
    """The map a values file holds: empty for a file of comments alone."""
    docs = gatelib.read_yaml_all(path)
    return docs[0] if docs and isinstance(docs[0], dict) else {}


def probe_unit(unit: Any, chart: Chart, probed: Probed) -> None:
    """Probe every key `unit`'s values set, in every environment it renders for,
    into `probed`. Raises CannotJudge when a render of the values alone fails."""
    for env in ra.ENVIRONMENTS:
        ok, message, plain = ra.template(unit, env)
        if ok and message == "no env delta":
            continue
        probed.renders += 1
        if not ok:
            raise CannotJudge(f"{unit.path} ({env}) does not render: {message}")
        files = ra.values_files(unit, env)
        keys = sorted({key for f in files for key in leaves(values_of(f))})
        pending = []
        for key in keys:
            if chart.declares(key):
                probed.declared.add(key)
                continue
            probed.set_in.setdefault(key, set()).add(env)
            probed.anchors[key] = next(
                key[:n] for n in range(1, len(key) + 1) if not chart.declares(key[:n])
            )
            if key not in probed.read:
                pending.append(key)
        if not pending:
            continue
        ok, message, again = ra.template(unit, env)
        probed.renders += 1
        if not ok:
            raise CannotJudge(f"{unit.path} ({env}) rendered once and then did not: {message}")
        for key in pending:
            for value in (None, SENTINEL):
                probed.renders += 1
                if differs(plain, again, render_with(unit, files, key, value)):
                    probed.read.add(key)
                    break


def findings(
    probed: Mapping[str, Probed], record: Mapping[str, Mapping[str, Unread]]
) -> tuple[list[str], list[tuple[str, str]]]:
    """(problems, listed): every key no chart reads that `record` does not list,
    and every entry that no longer holds; and, by source and key, each listed
    key that is still unread."""
    problems: list[str] = []
    listed: list[tuple[str, str]] = []
    for source, result in sorted(probed.items()):
        unread = {key for key in result.set_in if key not in result.read}
        entries = record.get(source, {})
        by_anchor: dict[Path, list[Path]] = {}
        for key in sorted(result.set_in):
            by_anchor.setdefault(result.anchors[key], []).append(key)
        named: dict[str, set[str]] = {}
        for anchor, keys in sorted(by_anchor.items()):
            if all(key in unread for key in keys):
                named[spell(anchor)] = set().union(*(result.set_in[key] for key in keys))
            else:
                named.update({spell(key): result.set_in[key] for key in keys if key in unread})
        for name, envs in sorted(named.items()):
            if name in entries:
                listed.append((source, name))
                continue
            problems.append(
                f"{source}: {name} is set in {', '.join(sorted(envs))}, and {result.chart} "
                f"neither declares nor reads it, so it configures nothing. Move it to the "
                f"path the chart reads, delete it, or list it in UNREAD with why it stays "
                f"and what removes it"
            )
        for name in sorted(set(entries) - set(named)):
            if any(
                spell(key) == name or spell(result.anchors[key]) == name for key in result.set_in
            ):
                why = "and the chart reads it now"
            elif any(spell(key) == name for key in result.declared):
                why = "and the chart declares it now"
            else:
                why = "which no values file sets"
            problems.append(f"UNREAD lists {name} under {source}, {why}: remove the entry")
    for source in sorted(set(record) - set(probed)):
        problems.append(f"UNREAD lists {source}, which no Helm unit renders: remove the entry")
    return problems, listed


def main(argv: Sequence[str] | None = None) -> int:
    del argv  # no options: the population is the tree
    gatelib.require("helm")
    units = [unit for unit in ra.discover() if unit.chart not in ra.SKIP_CHARTS]
    if not units:
        print(
            "Cannot run: no ApplicationSet names a Helm chart, so no values key was held to "
            "a chart. That is not the same as every key being read."
        )
        return gatelib.CANNOT_RUN

    charts: dict[tuple[str, str, str], Chart] = {}
    probed: dict[str, Probed] = {}
    failures = []
    for unit in units:
        pin = (unit.source, unit.chart, unit.version)
        if pin not in charts:
            archive = gatelib.chart_archive_or_exit(*pin)
            try:
                charts[pin] = load_chart(chart_files(archive.read_bytes()))
            except (tarfile.TarError, ValueError, yaml.YAMLError) as exc:
                failures.append(f"{unit.chart} {unit.version}: its archive cannot be read: {exc}")
                continue
        result = probed.setdefault(unit.path, Probed(f"{unit.chart} {unit.version}"))
        try:
            probe_unit(unit, charts[pin], result)
        except CannotJudge as exc:
            failures.append(str(exc))
    if failures:
        print("Cannot run: the renders the probes are compared to did not all complete:")
        for failure in failures:
            print(f"  {failure}")
        return gatelib.CANNOT_RUN

    problems, listed = findings(probed, UNREAD)
    print("Values keys (every key each Helm unit's values set, held to its pinned chart):")
    for source, name in listed:
        known = UNREAD[source][name]
        print(f"  unread  {source}: {name}")
        print(f"            why: {known.why}")
        print(f"            removed by: {known.removed_by}")
    for problem in problems:
        print(f"  FAIL    {problem}")
    if problems:
        return 1
    keys = sum(len(r.declared | set(r.set_in)) for r in probed.values())
    declared = sum(len(r.declared - set(r.set_in)) for r in probed.values())
    read = sum(len(r.read) for r in probed.values())
    renders = sum(r.renders for r in probed.values())
    print(
        f"\n✓ every key the values set is one its pinned chart declares or reads: {keys} key(s) "
        f"in {len(probed)} addon(s), {declared} declared, {read} read, {len(listed)} listed in "
        f"UNREAD ({renders} renders)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
