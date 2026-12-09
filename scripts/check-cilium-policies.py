#!/usr/bin/env python3
"""Cilium policy gate — every CiliumNetworkPolicy the catalog writes selects
pods that exist, admits only pods that exist and the node, and opens only ports
those pods serve.

WHY
    The API server, and every schema the catalog checks, accept a
    CiliumNetworkPolicy whatever its selectors match. One whose endpointSelector
    matches no pod holds nothing. One whose fromEndpoints matches no pod admits
    nothing, so the caller it was written for is refused, and nothing says so:
    Cilium drops the packets. And one that admits an entity past the node, port
    0, which Cilium reads as every port, or a port its pods do not serve, reads
    at review as the narrow policy it was meant to be. Falco's policy
    (addons/security/falco-resources) shows the cost: the node agent's scrape of
    :8765 is the route every Falco detection pages through on a full-tier
    cluster, and a scraper label that drifted would block it with no error
    anywhere.

WHAT IT HOLDS
    Every CiliumNetworkPolicy an in-tree Kustomize source renders, in every
    environment it renders for, against every pod template the fleet renders
    there, Helm units and catalog charts included. A policy and a pod are
    matched only where their two sources can share a cluster
    (render-addons.can_share_a_cluster, read as the disruption-budget gate reads
    it). A chart's own policies are the chart's, and are not held.

    - The endpointSelector selects a pod template in the policy's namespace.
    - Every ingress rule names its sources and its ports. A rule with neither
      fromEndpoints nor fromEntities admits every source, and one without
      toPorts, or with an entry that names no port, admits every port.
    - fromEntities admits `host` alone: the node the pod runs on, which is its
      kubelet's probes and any process or pod on its host network. Every other
      entity reaches past the node.
    - Each fromEndpoints selector selects a pod template in the namespace it
      names (k8s:io.kubernetes.pod.namespace), or in the policy's own where it
      names none, which is how Cilium scopes it.
    - Each port is a number from 1 to 65535 or a port name, with TCP, UDP or
      SCTP named as its protocol, and every pod template the endpointSelector
      selects serves it: a container declares that port, by number or by name,
      with that protocol. Cilium reads port 0 as every port, an endPort as a
      range, and a missing protocol as ANY.
    - The policy uses nothing else. Egress, deny rules, node selectors, CIDR,
      service and FQDN peers and L7 rules are refused rather than passed
      unread, until this gate holds them.

SELECTORS
    As Cilium reads one: matchLabels and matchExpressions over a pod's labels,
    a key's `k8s:` or `any:` source dropped, and io.kubernetes.pod.namespace
    read as the pod's namespace. A key with another source, or one of Cilium's
    own (io.cilium.*), names nothing a pod template carries, so the gate refuses
    to read it rather than call it a selector that matches nothing.
"""

from __future__ import annotations

import argparse
import importlib.util
import pathlib
import sys
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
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


db = _load("check_disruption_budgets", "check-disruption-budgets.py")
rd = db.rd

KIND = "CiliumNetworkPolicy"
# What a policy here may set. Each is held below; anything else is refused unread.
SPEC_KEYS = frozenset({"endpointSelector", "ingress", "description"})
RULE_KEYS = frozenset({"fromEndpoints", "fromEntities", "toPorts"})
TO_PORTS_KEYS = frozenset({"ports"})
PORT_KEYS = frozenset({"port", "protocol"})
SELECTOR_KEYS = frozenset({"matchLabels", "matchExpressions"})
# The one entity a policy here admits: the node its pod runs on.
ENTITIES = frozenset({"host"})
PROTOCOLS = frozenset({"TCP", "UDP", "SCTP"})
# The sources a selector key may name a pod's own labels by.
SOURCES = frozenset({"k8s", "any"})
NAMESPACE_LABEL = "io.kubernetes.pod.namespace"
HIGHEST_PORT = 65535


@dataclass(frozen=True)
class Pod:
    """One pod template as its cluster holds it."""

    owner: str  # the object carrying it, as a reader names it
    source: str
    namespace: str
    labels: Mapping[str, str]
    spec: Mapping[str, Any]
    cluster_labels: Mapping[str, str] = field(default_factory=dict)

    def serves(self, port: str, protocol: str) -> bool:
        """Whether a container declares the port, by number or name, with that protocol."""
        for container in self.spec.get("containers") or []:
            for declared in container.get("ports") or []:
                if str(declared.get("protocol") or "TCP") != protocol:
                    continue
                if port in (str(declared.get("containerPort")), declared.get("name")):
                    return True
        return False

    def __str__(self) -> str:
        return f"{self.owner} ({self.source})"


def pod_templates(node: Any) -> Iterator[tuple[Mapping[str, Any], Mapping[str, Any]]]:
    """Every (labels, pod spec) a rendered object carries, however deep: a
    mapping whose spec holds a list of containers, which is a Pod itself and
    every template a workload, a CronJob or a custom resource wraps."""
    if isinstance(node, Mapping):
        spec = node.get("spec")
        if isinstance(spec, Mapping) and isinstance(spec.get("containers"), list):
            yield (node.get("metadata") or {}).get("labels") or {}, spec
        for value in node.values():
            yield from pod_templates(value)
    elif isinstance(node, list):
        for value in node:
            yield from pod_templates(value)


@dataclass
class Cluster:
    """What one environment's renders put in a cluster."""

    policies: list[Any] = field(default_factory=list)  # check-disruption-budgets' Placed
    pods: list[Pod] = field(default_factory=list)

    def add(self, rendering: Any, written: bool, manifest: str) -> None:
        for doc in yaml.load_all(manifest, Loader=rd.ra._ManifestLoader):
            if not isinstance(doc, dict):
                continue
            meta = doc.get("metadata") or {}
            namespace = str(meta.get("namespace") or rendering.namespace)
            if written and doc.get("kind") == KIND:
                self.policies.append(
                    db.Placed(rendering.source, namespace, doc, rendering.cluster_labels)
                )
            owner = f"{doc.get('kind')} {namespace}/{meta.get('name')}"
            for labels, spec in pod_templates(doc):
                named = {str(k): str(v) for k, v in labels.items()}
                self.pods.append(
                    Pod(owner, rendering.source, namespace, named, spec, rendering.cluster_labels)
                )


def collect(work: Iterable[tuple[Any, bool]]) -> tuple[dict[str, Cluster], list[str]]:
    """Every environment's cluster, and what did not render. A source with no
    per-environment overlay lands in every one."""
    clusters: dict[str, Cluster] = {}
    everywhere: list[tuple[Any, bool, str]] = []
    failures: list[str] = []
    for r, written in work:
        ok, message, manifest = r.render()
        if not ok:
            failures.append(f"{r.what} ({r.env}) did not render: {message}")
        elif message != "rendered":
            continue
        elif r.env == rd.EVERY_ENVIRONMENT:
            everywhere.append((r, written, manifest))
        else:
            clusters.setdefault(r.env, Cluster()).add(r, written, manifest)
    for r, written, manifest in everywhere:
        for cluster in clusters.values():
            cluster.add(r, written, manifest)
    return clusters, failures


@dataclass(frozen=True)
class Selector:
    """A Cilium endpoint selector, as the pods it can select."""

    namespace: str
    match: Mapping[str, Any]  # a policy/v1 selector over the pod's own labels

    def selects(self, pod: Pod) -> bool:
        return pod.namespace == self.namespace and db.selects(self.match, pod.labels)

    def __str__(self) -> str:
        labels = ", ".join(f"{k}={v}" for k, v in sorted(self.match["matchLabels"].items()))
        return f"{self.namespace} {{{labels}}}"


def label_name(key: str) -> str | None:
    """The pod label a selector key names, or None for a key that names none."""
    source, colon, name = key.partition(":")
    if colon:
        if source not in SOURCES:
            return None
        key = name
    return None if key.startswith("io.cilium.") else key


def read_selector(selector: Any, namespace: str) -> Selector | str:
    """A selector as Cilium scopes it, in `namespace` unless it names another,
    or what keeps this gate from reading it."""
    if not isinstance(selector, dict):
        return "is not a selector"
    unread = sorted(set(selector) - SELECTOR_KEYS)
    if unread:
        return f"sets {', '.join(unread)}, which this gate does not read"
    labels: dict[str, str] = {}
    for key, value in (selector.get("matchLabels") or {}).items():
        name = label_name(str(key))
        if name is None:
            return f"names {key}, which no pod template carries"
        if name == NAMESPACE_LABEL:
            namespace = str(value)
        else:
            labels[name] = str(value)
    expressions: list[dict[str, Any]] = []
    for requirement in selector.get("matchExpressions") or []:
        key = str(requirement.get("key")) if isinstance(requirement, dict) else str(requirement)
        name = label_name(key)
        if not isinstance(requirement, dict) or name is None or name == NAMESPACE_LABEL:
            return f"has an expression on {key}, which this gate does not read"
        expressions.append({**requirement, "key": name})
    return Selector(namespace, {"matchLabels": labels, "matchExpressions": expressions})


def port_problem(rule: str, item: Any, selected: Sequence[Pod]) -> tuple[str, str]:
    """(the port and protocol an entry opens, or what is wrong with it)."""
    if not isinstance(item, dict):
        return "", f"{rule} has a port entry that is not one"
    unread = sorted(set(item) - PORT_KEYS)
    if unread:
        return "", (
            f"{rule} sets {', '.join(unread)} on a port, which this gate does not hold. "
            "Cilium reads an endPort as a range of ports"
        )
    port = str(item.get("port", "")).strip()
    if not port:
        return "", f"{rule} has a port entry naming no port, which Cilium reads as every port"
    if port.isdigit() and int(port) == 0:
        return "", f"{rule} opens port 0, which Cilium reads as every port"
    if port.isdigit() and int(port) > HIGHEST_PORT:
        return "", f"{rule} opens port {port}, which is no port"
    protocol = str(item.get("protocol") or "")
    if protocol not in PROTOCOLS:
        return "", (
            f"{rule} opens {port} with protocol {protocol or 'unset'}. Cilium reads a "
            "missing protocol as ANY: name TCP, UDP or SCTP"
        )
    for pod in selected:
        if not pod.serves(port, protocol):
            return "", (
                f"{rule} opens {port}/{protocol}, which {pod} does not serve: no container "
                "declares that port, by number or name, with that protocol"
            )
    return f"{port}/{protocol}", ""


def ports_of(rule: str, to_ports: Any, selected: Sequence[Pod]) -> tuple[list[str], list[str]]:
    """(the ports a rule opens, what is wrong with them)."""
    if not isinstance(to_ports, list) or not to_ports:
        return [], [f"{rule} names no port, so it admits every one"]
    opened: list[str] = []
    problems: list[str] = []
    for entry in to_ports:
        if not isinstance(entry, dict):
            problems.append(f"{rule} has a toPorts entry that is not one")
            continue
        unread = sorted(set(entry) - TO_PORTS_KEYS)
        if unread:
            problems.append(
                f"{rule} sets {', '.join(unread)} in toPorts, which this gate does not hold"
            )
        listed = entry.get("ports")
        if not isinstance(listed, list) or not listed:
            problems.append(f"{rule} has a toPorts entry naming no port, so it admits every one")
            continue
        for item in listed:
            port, problem = port_problem(rule, item, selected)
            if problem:
                problems.append(problem)
            else:
                opened.append(port)
    return opened, problems


def rule_problems(
    rule: str, body: Any, namespace: str, selected: Sequence[Pod], pods: Sequence[Pod]
) -> tuple[str, list[str]]:
    """(what one ingress rule admits, what is wrong with it)."""
    if not isinstance(body, dict):
        return "", [f"{rule} is not a rule"]
    problems: list[str] = []
    unread = sorted(set(body) - RULE_KEYS)
    if unread:
        problems.append(f"{rule} sets {', '.join(unread)}, which this gate does not hold")
    entities = body.get("fromEntities") or []
    peers = body.get("fromEndpoints") or []
    if not entities and not peers:
        problems.append(
            f"{rule} names no source, so it admits every one: name each caller in "
            "fromEndpoints, or the node as fromEntities: [host]"
        )
    sources: list[str] = []
    for entity in entities:
        if entity in ENTITIES:
            sources.append(str(entity))
        else:
            problems.append(
                f"{rule} admits the {entity} entity, which reaches past the node the pod runs "
                "on. host is the one entity a policy here admits"
            )
    for peer in peers:
        selector = read_selector(peer, namespace)
        if isinstance(selector, str):
            problems.append(f"{rule} has a fromEndpoints selector that {selector}")
            continue
        admitted = [str(p.owner) for p in pods if selector.selects(p)]
        if not admitted:
            problems.append(
                f"{rule} admits no pod: no pod template rendered beside it in {selector} "
                "carries those labels, so the caller it was written for is refused"
            )
        sources += sorted(set(admitted))
    opened, found = ports_of(rule, body.get("toPorts"), selected)
    problems += found
    return f"{', '.join(sources)} on {', '.join(opened)}", problems


def policy_problems(policy: Any, pods: Sequence[Pod]) -> tuple[str, list[str]]:
    """(what one policy holds, what is wrong with it), against the pods of the
    clusters it can land on."""
    beside = [p for p in pods if rd.ra.can_share_a_cluster(policy.cluster_labels, p.cluster_labels)]
    problems: list[str] = []
    unread = sorted(set(policy.spec) - SPEC_KEYS)
    if unread:
        problems.append(
            f"{policy} sets {', '.join(unread)}, which this gate does not hold. Extend the "
            "gate before a policy uses it, so it is read rather than passed"
        )
    selector = read_selector(policy.spec.get("endpointSelector"), policy.namespace)
    if isinstance(selector, str):
        return "", [*problems, f"{policy} has an endpointSelector that {selector}"]
    selected = [p for p in beside if selector.selects(p)]
    if not selected:
        problems.append(
            f"{policy} selects no pod: no pod template rendered beside it in {selector} "
            "carries those labels, so it holds nothing"
        )
    rules = policy.spec.get("ingress")
    if not isinstance(rules, list) or not rules:
        problems.append(f"{policy} has no ingress rule, so it holds no caller to anything")
        rules = []
    admits = []
    for number, body in enumerate(rules, 1):
        admitted, found = rule_problems(
            f"{policy}'s ingress rule {number}", body, policy.namespace, selected, beside
        )
        admits.append(admitted)
        problems += found
    owners = ", ".join(sorted({p.owner for p in selected}))
    return f"{policy} selects {owners}; admits {'; '.join(admits)}", problems


def sources() -> list[tuple[Any, bool]]:
    """Every source the render-determinism gate renders, each marked by whether
    the catalog writes it: an in-tree Kustomize overlay does, and a chart writes
    its own objects."""
    written = {
        (r.source, r.env)
        for r in (
            rd.kustomize_source(path, *where) for path, where in rd.kustomize_sources().items()
        )
    }
    return [(r, (r.source, r.env) in written) for r in rd.renderings()]


def check(work_of: Callable[[], Sequence[tuple[Any, bool]]]) -> int:
    work = work_of()
    refused = sorted({r.placement_refused for r, _ in work if r.placement_refused})
    if refused:
        for sentence in refused:
            print(f"Cannot run: {sentence}")
        return gatelib.CANNOT_RUN
    clusters, failures = collect(work)
    if failures:
        print(
            "Cannot run: these did not render, so the policies and the pods they name cannot be read:"
        )
        for f in failures:
            print(f"  {f}")
        return gatelib.CANNOT_RUN
    policies = sum(len(c.policies) for c in clusters.values())
    if not policies:
        print(
            f"Cannot run: {len(work)} render(s) held no {KIND} the catalog writes. "
            "addons/security/falco-resources writes one, so the renders read nothing."
        )
        return gatelib.CANNOT_RUN
    print("Cilium policies, per environment:")
    problems: list[str] = []
    for env, cluster in sorted(clusters.items()):
        for policy in cluster.policies:
            holds, found = policy_problems(policy, cluster.pods)
            problems += [f"{env}: {p}" for p in found]
            if not found:
                print(f"  {env}: {holds}")
    if problems:
        print(f"\n{len(problems)} Cilium policy problem(s):", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    print(
        f"\nEvery one of the {policies} selects pods that exist, admits only pods that "
        "exist and the node, and opens only ports those pods serve."
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    ).parse_args(argv)
    return check(sources)


if __name__ == "__main__":
    sys.exit(main())
