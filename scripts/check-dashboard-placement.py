#!/usr/bin/env python3
"""Every board and alert rule group lands where the system it reads runs.

WHY THIS EXISTS

applicationsets/dashboards.yaml delivers one kustomize root per generator, and
a root lands on the clusters its generator selects (dashboard_roots). A board
charts the series of some system, and that system lands on the clusters its own
ApplicationSet selects. The two are written in different files, and every file
still renders when they part. A board on a cluster without its system has none
of its series to chart. An absent() rule there pages for a system the cluster
never ran. A cluster running the system without its root has no board for it,
and no page when it stops reporting.

WHAT IT CHECKS

Each GrafanaDashboard and GrafanaAlertRuleGroup a root renders names, in its
`nanohype.dev/system` annotation, the Applications whose workloads the series
it reads describe or come from, comma-separated, as the sync-wave tables name
them (render-addons.application_name). The pipeline every series travels by,
otel-agent to otel-gateway to Amazon Managed Prometheus, is not named, and
neither are the kubelet's own series: a full-tier cluster has all of them
(docs/runbooks/observability-tier.md). Then:

  * the root lands only where each of those systems runs. Otherwise the object
    reaches a cluster without its system, where a board has none of its series
    to chart and an absent() rule pages for nothing;
  * the root lands everywhere they all run and a board can: every full-tier
    cluster (the clusters dashboards/base reaches) that runs all of them
    receives the root. Otherwise a cluster running the system has no board for
    it, or no page when it stops reporting.

Where a root lands and where an Application does is each generator's cluster
selector read whole, matchLabels and matchExpressions both
(dashboard_roots.Selector). A system can be put on some clusters by one
generator and on others by a second, or by something outside this catalog. It
runs on the clusters of any of them, so the root is held to them together
(Selector.covered_by), and each of them is held to the root the other way.

EXTERNAL records what something outside this catalog installs, where, and who
says so: the portal and the cluster-vend pipeline, which eks-fleet runs on the
hub, and the hub's Cilium, which landing-zone installs and the cilium
Application leaves alone. An object reading a system nothing installs names
none, and UNINSTALLED records it with why and what removes it. The gate prints
those on every run, and fails a record nothing uses any more or that an
Application makes redundant, as it fails an annotation naming a system it
cannot place.

Two rules hold every root whatever it renders:

  * it lands only where dashboards/base does. Those are the full-tier clusters,
    and any other has no grafana-operator to serve the kinds a root is made of;
  * no other root that can land on the same cluster renders the same object.
    Two Applications would each claim it, and removing it from either prunes
    the one the other still ships.

The objects are read out of `kustomize build` of each root, so an object sits
in the root that renders it, wherever its file is.

A tree the gate cannot read, such as a root that does not build or a selector
Kubernetes would not read, stops the gate with CANNOT_RUN, and a tree whose
roots render no board or rule group at all does too: a gate that held nothing
has not passed.
"""

from __future__ import annotations

import itertools
import pathlib
import sys
from collections.abc import Iterable, Mapping
from typing import NamedTuple

import dashboard_roots
import gatelib
import yaml

ROOT = dashboard_roots.ROOT
APPSETS = ROOT / "applicationsets"
BASE = ROOT / "dashboards" / "base"
ANNOTATION = "nanohype.dev/system"
HELD = ("GrafanaDashboard", "GrafanaAlertRuleGroup")

# The bound on each root's kustomize build. A build that runs out of it has
# produced nothing to read.
RENDER_TIMEOUT = 120


# Where each Application is placed and what it is named, read as every gate reads them.
ra = dashboard_roots.ra


class External(NamedTuple):
    """Where something outside this catalog runs a system, and who says so."""

    labels: Mapping[str, str]
    why: str

    @property
    def selector(self) -> dashboard_roots.Selector:
        return dashboard_roots.Selector(dict(self.labels))


EXTERNAL: dict[str, External] = {
    "cilium": External(
        {"environment": "hub"},
        "landing-zone's cluster-bootstrap installs Cilium on every cluster it "
        "bootstraps, and this catalog takes it over on all of them but the hub "
        "(renovate.json, the rule for the cilium chart).",
    ),
    "portal": External(
        {"environment": "hub"},
        "The ops control plane. eks-fleet runs it on the hub, the fleet's management "
        "plane (docs/configuration/environments.md).",
    ),
    "provider-opentofu": External(
        {"environment": "hub"},
        "Crossplane's provider-opentofu, the cluster-vend pipeline. eks-fleet runs it "
        "on the hub, the fleet's management plane (docs/configuration/environments.md).",
    ),
}


class Uninstalled(NamedTuple):
    """An object reading a system nothing installs, why, and what removes it."""

    why: str
    removed_by: str


UNINSTALLED: dict[str, Uninstalled] = {
    "GrafanaDashboard/falco": Uninstalled(
        "It reads falco_events, which falco-exporter serves. Nothing in this catalog "
        "installs falco-exporter, and Falco's own series are falcosecurity_*, so it "
        "charts nothing on any cluster it lands on.",
        "the change that puts a board of Falco's own series in its place, or removes it",
    ),
    "GrafanaDashboard/hubble-overview": Uninstalled(
        "It reads the logs of Hubble Observer, a program that prints Hubble's flows. "
        "Nothing in this catalog installs it, so the board charts nothing on any cluster "
        "it lands on.",
        "the change that installs Hubble Observer where this board lands, puts a board of "
        "the hubble_* series the node agent scrapes in its place, or removes it",
    ),
    "GrafanaDashboard/node-exporter-full": Uninstalled(
        "It reads node_exporter's node_* series. Nothing in this catalog installs "
        "node_exporter and the node agent scrapes none, so it charts nothing on any "
        "cluster it lands on.",
        "the change that installs node_exporter where this board lands, or removes the board",
    ),
}


class Placed(NamedTuple):
    """One place a system runs, and the file whose generator puts it there, or
    EXTERNAL where something outside this catalog does."""

    appset: str
    selector: dashboard_roots.Selector


class Held(NamedTuple):
    """A board or rule group, the root rendering it, and the systems it names."""

    root: dashboard_roots.Root
    kind: str
    name: str
    systems: tuple[str, ...] | None

    @property
    def key(self) -> str:
        return f"{self.kind}/{self.name}"


def refuse(sentence: str) -> int:
    print(f"Cannot run: {sentence}")
    print("This gate examined nothing, which is not the same as finding nothing.")
    return gatelib.CANNOT_RUN


def applications(appsets: pathlib.Path = APPSETS) -> dict[str, list[Placed]]:
    """Every Application the ApplicationSets make, by name, with where each lands.

    Each list element is placed by the generator it sits in, and a generator
    with no list makes one Application, placed by its own selector
    (render-addons.generators_of)."""
    out: dict[str, list[Placed]] = {}
    for path in sorted(appsets.glob("*.yaml")):
        for doc in gatelib.read_yaml_all(path):
            if not isinstance(doc, dict) or doc.get("kind") != "ApplicationSet":
                continue
            template = ((doc.get("spec") or {}).get("template") or {}).get("metadata") or {}
            for gen in ra.generators_of(doc):
                selector = dashboard_roots.Selector(
                    dict(gen.labels),
                    tuple(sorted({dashboard_roots.requirement(e, path) for e in gen.expressions})),
                )
                fields = [ra.template_fields(gen, el) for el in gen.elements] or [{}]
                for each in fields:
                    name = ra.application_name(path.name, template.get("name"), each)
                    out.setdefault(name, []).append(Placed(path.name, selector))
    return out


def rendered(root: dashboard_roots.Root) -> list[dict]:
    """Every object `root` renders."""
    proc = gatelib.run(
        ["kustomize", "build", str(root.path)],
        timeout=RENDER_TIMEOUT,
        what=f"kustomize build {root.name}",
    )
    if proc.returncode != 0:
        sys.exit(
            refuse(
                f"kustomize build {root.name} failed, so what it delivers could not be "
                f"read:\n{proc.stderr.strip()[:500]}"
            )
        )
    return [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]


def named(doc: Mapping) -> str:
    """An object as a finding names it."""
    return f"{doc.get('kind')}/{(doc.get('metadata') or {}).get('name')}"


def systems_named(doc: Mapping) -> tuple[str, ...] | None:
    """The systems an object names, or None when it names none."""
    annotations = (doc.get("metadata") or {}).get("annotations") or {}
    if ANNOTATION not in annotations:
        return None
    return tuple(part.strip() for part in str(annotations[ANNOTATION]).split(","))


def placements(system: str, apps: Mapping[str, list[Placed]]) -> list[Placed]:
    """Everywhere `system` runs, empty when nothing here can say: where each
    generator making it puts it, and where EXTERNAL records it."""
    placed = list(apps.get(system, []))
    if system in EXTERNAL:
        placed.append(Placed("EXTERNAL", EXTERNAL[system].selector))
    return placed


def spelled(placed: Iterable[Placed]) -> str:
    return " or ".join(f"{p.selector.where()} ({p.appset})" for p in placed)


def problems(held: Held, base: dashboard_roots.Root, apps: Mapping[str, list[Placed]]) -> list[str]:
    """What is wrong with where `held` lands, against the systems it names."""
    where = f"{held.root.name} delivers {held.key}"
    if held.systems is None:
        if held.key in UNINSTALLED:
            return []
        return [
            f"{where}, which names no system in {ANNOTATION}, so nothing says which "
            f"clusters it belongs on. Name the Applications whose workloads the series it "
            f"reads describe or come from."
        ]
    if held.key in UNINSTALLED:
        return [
            f"{where}, which names {', '.join(held.systems)}, and UNINSTALLED still records "
            f"that it reads a system nothing installs. Delete the record."
        ]
    found: dict[str, list[Placed]] = {}
    out: list[str] = []
    for system in held.systems:
        placed = placements(system, apps)
        if not placed:
            out.append(
                f"{where}, which names {system!r}: no ApplicationSet in "
                f"{dashboard_roots.relative(APPSETS)} makes an Application by that name and "
                f"EXTERNAL records no system by it, so where it runs is unknown."
            )
            continue
        found[system] = placed
        if not held.root.selector.covered_by([p.selector for p in placed]):
            out.append(
                f"{where} to every cluster where {held.root.where()}, and it reads "
                f"{system}, which runs only where {spelled(placed)}. On a cluster with the "
                f"root and not the system it has none of its series to read."
            )
    if out:
        return out
    for combination in itertools.product(*found.values()):
        together = base.selector
        for p in combination:
            together = together.meet(p.selector)
        if not held.root.selector.reaches_wherever(together):
            what = "board" if held.kind == "GrafanaDashboard" else "rule"
            out.append(
                f"{held.key} reads {', '.join(held.systems)}, which every full-tier cluster "
                f"where {together.where()} runs, and {held.root.name} lands only where "
                f"{held.root.where()}. Such a cluster outside the root runs the system with "
                f"no {what} for it."
            )
    return out


def stale(objects: Iterable[Held], apps: Mapping[str, list[Placed]]) -> list[str]:
    """Records nothing uses any more, and those an Application makes redundant."""
    keys = {held.key for held in objects}
    read = {s for held in objects for s in held.systems or ()}
    out = [
        f"UNINSTALLED records {key}, and no root renders it. Delete the record."
        for key in sorted(set(UNINSTALLED) - keys)
    ]
    for system, external in sorted(EXTERNAL.items()):
        made = apps.get(system, [])
        if system not in read:
            out.append(f"EXTERNAL records {system}, and no board or rule group names it.")
        elif external.selector.covered_by([p.selector for p in made]):
            out.append(
                f"EXTERNAL records {system} where {external.selector.where()}, and an "
                f"Application already runs it there: {spelled(made)}. Delete the record."
            )
    return out


def beyond(roots: Iterable[dashboard_roots.Root], base: dashboard_roots.Root) -> list[str]:
    """Roots that can land where `base` does not."""
    return [
        f"{root.name} lands where {root.where()}, and {base.name} only where {base.where()}. "
        f"A cluster outside that is not full tier: no grafana-operator serves the kinds "
        f"the root is made of, so its Application cannot sync there."
        for root in roots
        if not base.reaches_wherever(root)
    ]


def claimed_twice(delivered: Iterable[tuple[dashboard_roots.Root, Iterable[dict]]]) -> list[str]:
    """Objects two roots render that can both land on one cluster."""
    renders = [(root, {named(d) for d in docs}) for root, docs in delivered]
    return [
        f"{one.name} and {other.name} both render {key}, and both land where "
        f"{one.selector.meet(other.selector).where()}. Two Applications would each claim it "
        f"there. Render it from one of them."
        for (one, ours), (other, theirs) in itertools.combinations(renders, 2)
        if not one.selector.meet(other.selector).empty
        for key in sorted(ours & theirs)
    ]


def main() -> int:
    gatelib.require("kustomize")
    roots = dashboard_roots.roots()
    base = next((r for r in roots if r.path == BASE), None)
    if base is None:
        return refuse(
            f"{dashboard_roots.relative(dashboard_roots.APPSET)} delivers no "
            f"{dashboard_roots.relative(BASE)}, which marks the clusters a board can land on."
        )
    apps = applications()
    delivered = [(root, rendered(root)) for root in roots]
    objects = [
        Held(root, str(d["kind"]), str((d.get("metadata") or {}).get("name")), systems_named(d))
        for root, docs in delivered
        for d in docs
        if d.get("kind") in HELD
    ]
    if not objects:
        return refuse(
            f"no root {dashboard_roots.relative(dashboard_roots.APPSET)} delivers renders "
            f"a board or an alert rule group."
        )
    failures = beyond(roots, base) + claimed_twice(delivered)
    failures += [p for held in objects for p in problems(held, base, apps)] + stale(objects, apps)

    print("Board and rule group placement, per root:")
    for root in roots:
        mine = [held for held in objects if held.root == root]
        read = sorted({s for held in mine for s in held.systems or ()})
        print(
            f"  {root.name} ({root.where()}): {len(mine)} object(s), reading {', '.join(read) or 'nothing'}"
        )
    for system, external in sorted(EXTERNAL.items()):
        print(f"  EXTERNAL {system}: runs where {external.selector.where()}. {external.why}")
    for key, uninstalled in sorted(UNINSTALLED.items()):
        print(f"  UNINSTALLED {key}: {uninstalled.why} Removed by {uninstalled.removed_by}.")
    print()
    if failures:
        print(f"✗ {len(failures)} finding(s):")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    unplaced = sum(held.systems is None for held in objects)
    print(
        f"✓ {len(objects)} board(s) and rule group(s) in {len(roots)} roots: "
        f"{len(objects) - unplaced} land only where the systems they name run, and on every "
        f"full-tier cluster running them, and {unplaced} read a system nothing installs"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
