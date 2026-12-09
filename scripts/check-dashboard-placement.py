#!/usr/bin/env python3
"""Every board and alert rule group lands where the system it reads runs.

WHY THIS EXISTS

applicationsets/dashboards.yaml delivers one kustomize root per generator, and
a root lands on the clusters its generator selects (dashboard_roots). A board
charts the series of some system, and that system lands on the clusters its own
ApplicationSet selects. Nothing held the two together. dashboards/base reaches
every full-tier cluster, the hub among them, and it held the boards of a dozen
systems whose ApplicationSets select `environment NotIn [hub]`, Velero's, whose
ApplicationSet leaves out development as well, and OpenCost's, which runs only
where managed monitoring is enabled. Each charted nothing on the clusters
without its system. On a rule group the same mismatch is worse: an absent()
rule for a system a cluster does not run pages there for nothing, which is why
the roots were split, and the split was held by nothing but the moves that made
it.

WHAT IT CHECKS

Each GrafanaDashboard and GrafanaAlertRuleGroup a root renders names, in its
`nanohype.dev/system` annotation, the Applications whose workloads the series
it reads describe or come from, comma-separated, as the sync-wave tables name
them (render-addons.application_name). The pipeline every series travels by,
otel-agent to otel-gateway to Amazon Managed Prometheus, is not named, and
neither are the kubelet's own series: every full-tier cluster has both. Then:

  * the root lands only where each of those Applications runs: the generator
    making the Application reaches every cluster the root does. Otherwise the
    object reaches a cluster without its system, where a board charts nothing
    and an absent() rule pages for nothing;
  * the root lands everywhere they all run and a board can: every full-tier
    cluster (the clusters dashboards/base reaches) that runs all of them
    receives the root. Otherwise a cluster running the system has no board for
    it, or no page when it stops reporting.

Where a root lands and where an Application does is each generator's cluster
selector read whole, matchLabels and matchExpressions both
(dashboard_roots.Selector). An Application two generators make with different
selectors lands on the clusters of either, and one selector cannot say that, so
a root is held to it when one of them reaches every cluster the root does, and
each of them is held to the root the other way.

A system this catalog does not install has no ApplicationSet to read: the
portal and the cluster-vend pipeline run on the hub, installed by eks-fleet.
EXTERNAL records where each runs and who says so, and the system is held the
same way. An object reading a system nothing installs names none, and
UNINSTALLED records it with why and what removes it. The gate prints those on
every run, and fails a record nothing uses any more, as it fails an annotation
naming a system it cannot place.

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
    """A system no ApplicationSet here installs: where it runs, and who says so."""

    labels: Mapping[str, str]
    why: str


EXTERNAL: dict[str, External] = {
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
    "GrafanaDashboard/node-exporter-full": Uninstalled(
        "It reads node_exporter's node_* series. Nothing in this catalog installs "
        "node_exporter and the node agent scrapes none, so it charts nothing on any "
        "cluster it lands on.",
        "the change that installs node_exporter where this board lands, or removes the board",
    ),
}


class Placed(NamedTuple):
    """Where one generator places an Application, and the file it is written in."""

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
    """Every board and rule group `root` renders."""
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
    return [
        d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict) and d.get("kind") in HELD
    ]


def systems_named(doc: Mapping) -> tuple[str, ...] | None:
    """The systems an object names, or None when it names none."""
    annotations = (doc.get("metadata") or {}).get("annotations") or {}
    if ANNOTATION not in annotations:
        return None
    return tuple(part.strip() for part in str(annotations[ANNOTATION]).split(","))


def placements(system: str, apps: Mapping[str, list[Placed]]) -> list[Placed] | None:
    """Where `system` runs, or None when nothing here can say."""
    if system in apps:
        return apps[system]
    if system in EXTERNAL:
        return [Placed("EXTERNAL", dashboard_roots.Selector(dict(EXTERNAL[system].labels)))]
    return None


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
        if placed is None:
            out.append(
                f"{where}, which names {system!r}: no ApplicationSet in "
                f"{dashboard_roots.relative(APPSETS)} makes an Application by that name and "
                f"EXTERNAL records no system by it, so where it runs is unknown."
            )
            continue
        found[system] = placed
        if not any(p.selector.reaches_wherever(held.root.selector) for p in placed):
            out.append(
                f"{where} to every cluster where {held.root.where()}, and it reads "
                f"{system}, which runs only where {spelled(placed)}. On a cluster with the "
                f"root and not the system it charts nothing, or pages for nothing."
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
    """Records nothing uses any more."""
    keys = {held.key for held in objects}
    named = {s for held in objects for s in held.systems or ()}
    out = [
        f"UNINSTALLED records {key}, and no root renders it. Delete the record."
        for key in sorted(set(UNINSTALLED) - keys)
    ]
    for system in sorted(EXTERNAL):
        if system in apps:
            out.append(
                f"EXTERNAL records {system}, and {apps[system][0].appset} makes an "
                f"Application by that name. The record would stand in for where it runs."
            )
        elif system not in named:
            out.append(f"EXTERNAL records {system}, and no board or rule group names it.")
    return out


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
    objects = [
        Held(root, str(d["kind"]), str((d.get("metadata") or {}).get("name")), systems_named(d))
        for root in roots
        for d in rendered(root)
    ]
    if not objects:
        return refuse(
            f"no root {dashboard_roots.relative(dashboard_roots.APPSET)} delivers renders "
            f"a board or an alert rule group."
        )
    failures = [p for held in objects for p in problems(held, base, apps)] + stale(objects, apps)

    print("Board and rule group placement, per root:")
    for root in roots:
        mine = [held for held in objects if held.root == root]
        named = sorted({s for held in mine for s in held.systems or ()})
        print(
            f"  {root.name} ({root.where()}): {len(mine)} object(s), reading {', '.join(named) or 'nothing'}"
        )
    for system, external in sorted(EXTERNAL.items()):
        runs = dashboard_roots.Selector(dict(external.labels)).where()
        print(f"  EXTERNAL {system}: runs where {runs}. {external.why}")
    for key, uninstalled in sorted(UNINSTALLED.items()):
        print(f"  UNINSTALLED {key}: {uninstalled.why} Removed by {uninstalled.removed_by}.")
    print()
    if failures:
        print(f"✗ {len(failures)} finding(s):")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(
        f"✓ every board and rule group ({len(objects)} in {len(roots)} roots) lands only "
        f"where the systems it reads run, and on every full-tier cluster running them"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
