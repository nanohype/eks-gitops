#!/usr/bin/env python3
"""Disruption-budget gate — every PodDisruptionBudget the fleet renders allows
an eviction, covers a pod, and shares no pod with another budget.

WHY
    A node drain evicts through the eviction API, and the API refuses an
    eviction a PodDisruptionBudget does not allow. Karpenter consolidates,
    expires and replaces nodes that way, and an EKS node upgrade drains them.
    So a budget that allows no disruption at the replicas its pods run —
    minAvailable: 1 over one replica, say — makes every node one of its pods
    lands on undrainable: the drain waits, and the node is never consolidated,
    replaced or upgraded. A budget whose selector matches no pod is accepted,
    reports nothing, and protects nothing. And the eviction API refuses outright
    a pod that more than one budget covers.

WHAT IS RENDERED
    Every source the render-determinism gate renders, in every environment
    (renderings() in scripts/check-render-determinism.py). A budget is matched
    against every workload in its namespace in that environment, whichever
    source renders it: each *-resources Kustomize source ships a budget for a
    Deployment its chart renders. One environment holds more than one cluster,
    though, and two sources whose generators select clusters by different
    values of one label never share one: the full and floor observability tiers
    both render monitoring/otel-gateway, each on its own clusters. So a budget
    and a workload are matched only when their sources can share a cluster
    (render-addons.can_share_a_cluster over the matchLabels of the generator
    that deploys each Helm unit and each in-tree overlay; a catalog chart's are
    not read, so it can land beside anything). The match is existential: some
    cluster can hold both, not every cluster the budget lands on holds the
    workload. So a budget on every cluster over a workload only full-tier
    clusters run reads as covering it, though on a floor-tier cluster it covers
    nothing. That is right for a budget that blocks drains and for a pod two
    budgets cover, which show wherever the two meet; a budget that covers
    nothing somewhere blocks no drain there. A source whose generators select
    different clusters has no one placement to read, and the gate refuses to
    run on it.
    An object that names no namespace lands in its source's destination, which
    is known for a Helm unit; anywhere else it is matched only within its own
    source.

THE ARITHMETIC
    The disruption controller's, at kubernetes v1.36.0
    (pkg/controller/disruption/disruption.go). A budget covers the pods its
    selector matches in its namespace: an absent selector matches none and an
    empty one matches every pod (apimachinery's LabelSelectorAsSelector).
    maxUnavailable, which takes precedence, and a percentage minAvailable are
    scaled against the replicas, rounding up; an integer minAvailable is the
    number of pods that must stay healthy (getExpectedPodCount). Disruptions
    allowed are the healthy pods less the ones that must stay. A workload keeps
    its spec.replicas, 1 when unset, or the floor of a HorizontalPodAutoscaler
    or KEDA ScaledObject that targets it, and never fewer than one pod while a
    scaler can start one: the fewest pods it runs is when a drain is likeliest
    to find no disruption to spend.
"""

from __future__ import annotations

import argparse
import importlib.util
import pathlib
import re
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any

import gatelib
import yaml


def _load(name: str, file: str) -> ModuleType:
    """A sibling gate, loaded by path: its file name is hyphenated."""
    path = pathlib.Path(__file__).resolve().parent / file
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader, f"{path} is not loadable as a module"
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # a dataclass resolves its annotations here
    spec.loader.exec_module(module)
    return module


rd = _load("check_render_determinism", "check-render-determinism.py")

# The controllers the disruption controller scales a budget against
# (disruption.go, finders): a pod of anything else counts toward no budget.
WORKLOADS = ("Deployment", "StatefulSet", "ReplicaSet", "ReplicationController")
# Each scaler kind, the field naming the fewest replicas it keeps, and that
# field's default.
SCALERS = {"HorizontalPodAutoscaler": ("minReplicas", 1), "ScaledObject": ("minReplicaCount", 0)}

PERCENT = re.compile(r"(\d+)%")


@dataclass(frozen=True)
class Placed:
    """One rendered object as its cluster holds it."""

    source: str
    namespace: str  # "" when neither the object nor its source names one
    doc: Mapping[str, Any]
    # The clusters its source lands on, as Rendering.cluster_labels reads them.
    cluster_labels: Mapping[str, str] = field(default_factory=dict)

    @property
    def kind(self) -> str:
        return str(self.doc.get("kind"))

    @property
    def name(self) -> str:
        return str((self.doc.get("metadata") or {}).get("name"))

    @property
    def spec(self) -> Mapping[str, Any]:
        spec = self.doc.get("spec")
        return spec if isinstance(spec, dict) else {}

    def beside(self, other: Placed) -> bool:
        """Whether the two land in the same namespace of the same cluster."""
        if not rd.ra.can_share_a_cluster(self.cluster_labels, other.cluster_labels):
            return False
        if self.namespace or other.namespace:
            return self.namespace == other.namespace
        return self.source == other.source

    def __str__(self) -> str:
        where = self.namespace or f"the destination of {self.source}"
        return f"{self.kind} {where}/{self.name} ({self.source})"


@dataclass
class Cluster:
    """What one environment's renders put in a cluster."""

    budgets: list[Placed] = field(default_factory=list)
    workloads: list[Placed] = field(default_factory=list)
    scalers: list[Placed] = field(default_factory=list)

    def add(self, rendering: Any, manifest: str) -> None:
        for doc in yaml.load_all(manifest, Loader=rd.ra._ManifestLoader):
            if not isinstance(doc, dict):
                continue
            kind = doc.get("kind")
            namespace = (doc.get("metadata") or {}).get("namespace") or rendering.namespace
            placed = Placed(rendering.source, str(namespace), doc, rendering.cluster_labels)
            if kind == "PodDisruptionBudget":
                self.budgets.append(placed)
            elif kind in WORKLOADS:
                self.workloads.append(placed)
            elif kind in SCALERS:
                self.scalers.append(placed)


def collect(renderings: Iterable[Any]) -> tuple[dict[str, Cluster], list[str]]:
    """Every environment's cluster, and what did not render. A source with no
    per-environment overlay lands in every one."""
    clusters: dict[str, Cluster] = {}
    everywhere: list[tuple[Any, str]] = []
    failures: list[str] = []
    for r in renderings:
        ok, message, manifest = r.render()
        if not ok:
            failures.append(f"{r.what} ({r.env}) did not render: {message}")
        elif message != "rendered":
            continue
        elif r.env == rd.EVERY_ENVIRONMENT:
            everywhere.append((r, manifest))
        else:
            clusters.setdefault(r.env, Cluster()).add(r, manifest)
    for r, manifest in everywhere:
        for cluster in clusters.values():
            cluster.add(r, manifest)
    return clusters, failures


def selects(selector: Any, labels: Mapping[str, Any]) -> bool:
    """Whether a policy/v1 selector matches a pod's labels. An absent selector
    matches nothing and an empty one everything, and an operator the API does
    not know makes the selector match nothing."""
    if not isinstance(selector, dict):
        return False
    for key, value in (selector.get("matchLabels") or {}).items():
        if labels.get(key) != value:
            return False
    for requirement in selector.get("matchExpressions") or []:
        key, op = requirement.get("key"), requirement.get("operator")
        values = requirement.get("values") or []
        present = key in labels
        if op == "In":
            matched = present and labels[key] in values
        elif op == "NotIn":
            matched = not (present and labels[key] in values)
        elif op == "Exists":
            matched = present
        elif op == "DoesNotExist":
            matched = not present
        else:
            matched = False
        if not matched:
            return False
    return True


def pod_labels(workload: Placed) -> Mapping[str, Any]:
    template = workload.spec.get("template") or {}
    return (template.get("metadata") or {}).get("labels") or {}


def fewest_pods(workload: Placed, scalers: Sequence[Placed]) -> int:
    """The fewest pods the workload runs while it runs any."""
    for scaler in scalers:
        target = scaler.spec.get("scaleTargetRef") or {}
        if (
            scaler.beside(workload)
            and target.get("name") == workload.name
            and target.get("kind", "Deployment") == workload.kind
        ):
            key, default = SCALERS[scaler.kind]
            least = scaler.spec.get(key)
            return max(1, default if least is None else int(least))
    replicas = workload.spec.get("replicas")
    return 1 if replicas is None else int(replicas)


def scaled(value: Any, total: int) -> int | None:
    """A budget's int-or-percent value against `total` pods, a percentage
    rounding up (intstr.GetScaledValueFromIntOrPercent with roundUp), or None
    when the API server would refuse it: a negative number, or a string that is
    not a percentage of at most 100."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    m = PERCENT.fullmatch(str(value))
    if not m or int(m[1]) > 100:
        return None
    return -(-int(m[1]) * total // 100)


def budget_problems(budget: Placed, covered: Sequence[Placed], pods: int) -> list[str]:
    """What is wrong with one budget over the workloads it covers, which run
    `pods` pods between them at their fewest."""
    if not covered:
        return [
            f"{budget} covers no pod: no Deployment, StatefulSet, ReplicaSet or "
            "ReplicationController in its namespace carries labels its selector "
            "matches, so it protects nothing"
        ]
    spec = budget.spec
    if "maxUnavailable" in spec and "minAvailable" in spec:
        return [f"{budget} sets both minAvailable and maxUnavailable, which the API server refuses"]
    if "maxUnavailable" in spec:
        unavailable = scaled(spec["maxUnavailable"], pods)
        if unavailable is None:
            return [
                f"{budget} sets maxUnavailable {spec['maxUnavailable']!r}, which is neither a "
                "count nor a percentage of at most 100"
            ]
        must_stay = max(0, pods - unavailable)
    elif "minAvailable" in spec:
        must_stay_or_none = scaled(spec["minAvailable"], pods)
        if must_stay_or_none is None:
            return [
                f"{budget} sets minAvailable {spec['minAvailable']!r}, which is neither a "
                "count nor a percentage of at most 100"
            ]
        must_stay = must_stay_or_none
    else:
        return [
            f"{budget} sets neither minAvailable nor maxUnavailable, so it keeps no pod "
            "healthy and protects nothing"
        ]
    # Workloads scaled to nothing leave no pod for a drain to wait on.
    if pods and pods - must_stay < 1:
        names = ", ".join(f"{w.kind} {w.name}" for w in covered)
        return [
            f"{budget} allows no disruption: {names} run {pods} pod(s) at the fewest, and "
            f"it requires {must_stay} healthy. A node drain, Karpenter's consolidation and a "
            "node upgrade all wait on any node one of those pods runs on"
        ]
    return []


def cluster_problems(env: str, cluster: Cluster) -> list[str]:
    problems: list[str] = []
    budgets_of: dict[int, list[Placed]] = {}
    for budget in cluster.budgets:
        covered = [
            w
            for w in cluster.workloads
            if w.beside(budget) and selects(budget.spec.get("selector"), pod_labels(w))
        ]
        for w in covered:
            budgets_of.setdefault(id(w), []).append(budget)
        pods = sum(fewest_pods(w, cluster.scalers) for w in covered)
        problems += [f"{env}: {p}" for p in budget_problems(budget, covered, pods)]
    for w in cluster.workloads:
        over = budgets_of.get(id(w), [])
        if len(over) > 1:
            problems.append(
                f"{env}: {w} is covered by {len(over)} budgets ("
                + ", ".join(b.name for b in over)
                + "), and the eviction API refuses a pod more than one budget covers"
            )
    return problems


def check(renderings: Callable[[], Sequence[Any]]) -> int:
    work = renderings()
    refused = sorted({r.placement_refused for r in work if r.placement_refused})
    if refused:
        for sentence in refused:
            print(f"Cannot run: {sentence}")
        return gatelib.CANNOT_RUN
    clusters, failures = collect(work)
    if failures:
        print("Cannot run: these did not render, so their budgets cannot be read:")
        for f in failures:
            print(f"  {f}")
        return gatelib.CANNOT_RUN
    budgets = sum(len(c.budgets) for c in clusters.values())
    if not budgets:
        print(
            f"Cannot run: {len(work)} render(s) held no PodDisruptionBudget. This catalog "
            "ships several, so the renders read nothing."
        )
        return gatelib.CANNOT_RUN
    print("Disruption budgets, per environment:")
    for env, c in sorted(clusters.items()):
        print(f"  {env}: {len(c.budgets)} budget(s) over {len(c.workloads)} workload(s)")
    problems = [p for env, c in sorted(clusters.items()) for p in cluster_problems(env, c)]
    if problems:
        print(f"\n{len(problems)} disruption budget problem(s):", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    print(
        f"\nEvery one of the {budgets} covers a pod, allows an eviction at the fewest pods "
        "it covers, and shares no pod with another."
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    ).parse_args(argv)
    return check(rd.renderings)


if __name__ == "__main__":
    sys.exit(main())
