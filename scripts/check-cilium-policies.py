#!/usr/bin/env python3
"""Cilium policy gate — every CiliumNetworkPolicy the catalog writes selects
pods that exist, admits only the node and the workloads it names, and opens
only ports those pods serve.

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
    - Each fromEndpoints selector selects the pods of one workload, in the
      namespace it names (k8s:io.kubernetes.pod.namespace) or in the policy's
      own where it names none, which is how Cilium scopes it. It carries every
      label the workload's controller selects its pods by, so a peer narrowed to
      a namespace, or to a label another workload shares, is refused. The policy
      names the workloads its peers are written for, in its nanohype.dev/peers
      annotation, and the workloads its peers select are exactly those: a peer
      swapped to another workload's pods, the policy's own included, is refused.
      A workload whose controller selects its pods by expression is refused
      rather than read.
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
# The annotation a policy names the workloads its peers are written for in:
# a comma-separated list, each as "<Kind> <namespace>/<name>".
PEERS = "nanohype.dev/peers"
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
    # The labels the owning workload's controller selects its pods by, or None
    # for an owner that selects none (a Pod, a CronJob, a custom resource).
    selector: Mapping[str, str] | None = None
    # Why that selector cannot be read, when it cannot.
    selector_unread: str = ""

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


def controller_selector(doc: Mapping[str, Any]) -> tuple[dict[str, str] | None, str]:
    """(the labels a workload's controller selects its pods by, why they cannot
    be read). A workload is an object whose spec carries a pod template beside
    its selector; anything else selects no pods of its own."""
    spec = doc.get("spec")
    if not isinstance(spec, Mapping) or "template" not in spec:
        return None, ""
    selector = spec.get("selector")
    if not isinstance(selector, Mapping):
        return None, ""
    if selector.get("matchExpressions"):
        return None, "selects its pods by expression, which this gate does not read"
    return {str(k): str(v) for k, v in (selector.get("matchLabels") or {}).items()}, ""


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
            selector, unread = controller_selector(doc)
            for labels, spec in pod_templates(doc):
                named = {str(k): str(v) for k, v in labels.items()}
                self.pods.append(
                    Pod(
                        owner,
                        rendering.source,
                        namespace,
                        named,
                        spec,
                        rendering.cluster_labels,
                        selector,
                        unread,
                    )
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


def peer_problems(
    rule: str, selector: Selector, pods: Sequence[Pod]
) -> tuple[list[str], list[str]]:
    """(the workloads one fromEndpoints selector admits, what is wrong with it)."""
    admitted = [p for p in pods if selector.selects(p)]
    owners = sorted({p.owner for p in admitted})
    if not owners:
        return [], [
            f"{rule} admits no pod: no pod template rendered beside it in {selector} "
            "carries those labels, so the caller it was written for is refused"
        ]
    if len(owners) > 1:
        return owners, [
            f"{rule} has a peer, {selector}, that admits the pods of {len(owners)} workloads "
            f"({', '.join(owners)}). A peer admits one workload, by the labels its "
            "controller selects it by"
        ]
    pod = admitted[0]
    if pod.selector_unread:
        return owners, [f"{rule} admits {pod.owner}, which {pod.selector_unread}"]
    labels = selector.match["matchLabels"]
    missing = sorted(f"{k}={v}" for k, v in (pod.selector or {}).items() if labels.get(k) != v)
    if missing:
        return owners, [
            f"{rule} admits {pod.owner} without the labels its controller selects it by "
            f"({', '.join(missing)}), so another workload carrying the peer's labels would "
            "be admitted too"
        ]
    return owners, []


def rule_problems(
    rule: str, body: Any, namespace: str, selected: Sequence[Pod], pods: Sequence[Pod]
) -> tuple[str, list[str], set[str]]:
    """(what one ingress rule admits, what is wrong with it, the workloads its
    peers admit)."""
    if not isinstance(body, dict):
        return "", [f"{rule} is not a rule"], set()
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
    workloads: set[str] = set()
    for peer in peers:
        selector = read_selector(peer, namespace)
        if isinstance(selector, str):
            problems.append(f"{rule} has a fromEndpoints selector that {selector}")
            continue
        owners, found = peer_problems(rule, selector, pods)
        problems += found
        workloads.update(owners)
        sources += owners
    opened, found = ports_of(rule, body.get("toPorts"), selected)
    problems += found
    return f"{', '.join(sources)} on {', '.join(opened)}", problems, workloads


def named_peer_problems(policy: Any, peers: set[str]) -> list[str]:
    """What is wrong between the workloads a policy's peers admit and the ones
    its nanohype.dev/peers annotation names."""
    annotations = (policy.doc.get("metadata") or {}).get("annotations") or {}
    named = {n.strip() for n in str(annotations.get(PEERS) or "").split(",") if n.strip()}
    if peers and not named:
        return [
            f"{policy} names no workload its peers are written for. Set {PEERS} to the ones "
            f"meant, which would read {', '.join(sorted(peers))} if those are they"
        ]
    problems = [
        f"{policy} admits {owner} through a peer, and {PEERS} does not name it"
        for owner in sorted(peers - named)
    ]
    problems += [
        f"{policy} names {owner} in {PEERS}, and no peer admits it"
        for owner in sorted(named - peers)
    ]
    return problems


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
    peers: set[str] = set()
    for number, body in enumerate(rules, 1):
        admitted, found, workloads = rule_problems(
            f"{policy}'s ingress rule {number}", body, policy.namespace, selected, beside
        )
        admits.append(admitted)
        problems += found
        peers |= workloads
    problems += named_peer_problems(policy, peers)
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
        f"\nEvery one of the {policies} selects pods that exist, admits only the node "
        "and the workloads it names, and opens only ports those pods serve."
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    ).parse_args(argv)
    return check(sources)


if __name__ == "__main__":
    sys.exit(main())
