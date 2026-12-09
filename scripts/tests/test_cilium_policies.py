"""Unit tests for the Cilium policy gate.

A CiliumNetworkPolicy whose selectors match no pod is accepted by the API
server and every schema, and holds or admits nothing; one that admits an entity
past the node, port 0 or a port its pods do not serve reads at review as the
narrow policy it was meant to be. Each verdict is held here against renders
built in the test, shaped like Falco's policy and the pods it names.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from typing import Any
from unittest import mock

import yaml
from gateloader import load

cp = load("check-cilium-policies")

FALCO_LABELS = {"app.kubernetes.io/name": "falco", "app.kubernetes.io/instance": "falco"}
AGENT_LABELS = {
    "app.kubernetes.io/name": "opentelemetry-collector",
    "app.kubernetes.io/instance": "otel-agent",
    "component": "agent-collector",
}
WEB = [{"containerPort": 8765, "name": "web", "protocol": "TCP"}]
AGENT = "DaemonSet otel-agent/otel-agent-agent"

# The two observability tiers' ApplicationSets select their clusters by one
# label with two values, so no cluster holds both.
FULL = {"observability/tier": "full"}
FLOOR = {"observability/tier": "floor"}


def daemonset(name: str, namespace: str | None, labels: dict[str, str], ports: Any = None) -> dict:
    container: dict[str, Any] = {"name": name}
    if ports is not None:
        container["ports"] = ports
    meta: dict[str, Any] = {"name": name}
    if namespace is not None:
        meta["namespace"] = namespace
    return {
        "kind": "DaemonSet",
        "metadata": meta,
        "spec": {
            "selector": {"matchLabels": dict(labels)},
            "template": {"metadata": {"labels": labels}, "spec": {"containers": [container]}},
        },
    }


def policy(**spec: Any) -> dict:
    return {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumNetworkPolicy",
        "metadata": {
            "name": "falco",
            "namespace": "falco",
            "annotations": {cp.PEERS: AGENT},
        },
        "spec": spec,
    }


def falco_spec(**overrides: Any) -> dict:
    """Falco's policy as addons/security/falco-resources writes it."""
    spec: dict[str, Any] = {
        "endpointSelector": {"matchLabels": dict(FALCO_LABELS)},
        "ingress": [
            {
                "fromEntities": ["host"],
                "toPorts": [{"ports": [{"port": "8765", "protocol": "TCP"}]}],
            },
            {
                "fromEndpoints": [
                    {
                        "matchLabels": {
                            "k8s:io.kubernetes.pod.namespace": "otel-agent",
                            "app.kubernetes.io/name": "opentelemetry-collector",
                            "app.kubernetes.io/instance": "otel-agent",
                            "component": "agent-collector",
                        }
                    }
                ],
                "toPorts": [{"ports": [{"port": "8765", "protocol": "TCP"}]}],
            },
        ],
    }
    spec.update(overrides)
    return spec


def pod(
    labels: dict[str, str],
    namespace: str = "falco",
    ports: Any = None,
    cluster: dict[str, str] | None = None,
    owner: str = "DaemonSet falco/falco",
    selector: dict[str, str] | None = None,
    unread: str = "",
) -> Any:
    containers = [{"name": "c", "ports": WEB if ports is None else ports}]
    return cp.Pod(
        owner, "s", namespace, labels, {"containers": containers}, cluster or {}, selector, unread
    )


def placed(spec: Any, cluster: dict[str, str] | None = None, peers: str | None = AGENT) -> Any:
    meta: dict[str, Any] = {"name": "falco"}
    if peers is not None:
        meta["annotations"] = {cp.PEERS: peers}
    doc = {"kind": "CiliumNetworkPolicy", "metadata": meta, "spec": spec}
    return cp.db.Placed("addons/security/falco-resources", "falco", doc, cluster or {})


def rendering(
    source: str,
    env: str,
    docs: list[Any],
    ok: bool = True,
    message: str = "rendered",
    namespace: str = "",
    labels: dict[str, str] | None = None,
    refused: str = "",
) -> Any:
    manifest = yaml.safe_dump_all(docs)
    return cp.rd.Rendering(
        source,
        env,
        f"x {source}",
        lambda: (ok, message, manifest),
        namespace,
        labels or {},
        refused,
    )


def fleet(cnp: dict, env: str = "development") -> list[tuple[Any, bool]]:
    """Falco and the node agent as their charts render them, and a policy the
    catalog writes."""
    return [
        (
            rendering(
                "addons/security/falco",
                env,
                [daemonset("falco", None, FALCO_LABELS, WEB)],
                namespace="falco",
            ),
            False,
        ),
        (
            rendering(
                "addons/observability/otel-agent",
                env,
                [daemonset("otel-agent-agent", None, AGENT_LABELS)],
                namespace="otel-agent",
            ),
            False,
        ),
        (rendering("addons/security/falco-resources", env, [cnp]), True),
    ]


def quiet(fn, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = fn(*args)
    return result, out.getvalue(), err.getvalue()


class PodTemplates(unittest.TestCase):
    def test_a_workload_a_cronjob_a_pod_and_a_list_are_read(self):
        cron = {
            "kind": "CronJob",
            "spec": {
                "jobTemplate": {
                    "spec": {
                        "template": {"metadata": {"labels": {"a": "1"}}, "spec": {"containers": []}}
                    }
                }
            },
        }
        bare = {"kind": "Pod", "metadata": {"labels": {"b": "2"}}, "spec": {"containers": []}}
        unlabelled = {"kind": "Pod", "spec": {"containers": []}}
        found = list(cp.pod_templates([daemonset("d", "n", {"c": "3"}), cron, bare, unlabelled]))
        self.assertEqual([labels for labels, _ in found], [{"c": "3"}, {"a": "1"}, {"b": "2"}, {}])

    def test_a_spec_without_a_list_of_containers_is_no_pod(self):
        schema = {"spec": {"containers": {"type": "array"}}}
        self.assertEqual(list(cp.pod_templates([schema, {"spec": "x"}, "text"])), [])


class Serving(unittest.TestCase):
    def test_a_port_is_served_by_number_or_name_with_its_protocol(self):
        p = pod(FALCO_LABELS)
        self.assertTrue(p.serves("8765", "TCP"))
        self.assertTrue(p.serves("web", "TCP"))
        self.assertFalse(p.serves("8765", "UDP"))
        self.assertFalse(p.serves("8766", "TCP"))
        self.assertFalse(p.serves("metrics", "TCP"))

    def test_an_undeclared_protocol_is_tcp_and_a_container_without_ports_serves_none(self):
        self.assertTrue(pod(FALCO_LABELS, ports=[{"containerPort": 80}]).serves("80", "TCP"))
        self.assertFalse(
            cp.Pod("o", "s", "n", {}, {"containers": [{"name": "c"}]}).serves("80", "TCP")
        )
        self.assertFalse(cp.Pod("o", "s", "n", {}, {}).serves("80", "TCP"))

    def test_a_pod_names_its_owner_and_source(self):
        self.assertEqual(str(pod(FALCO_LABELS)), "DaemonSet falco/falco (s)")


class Selectors(unittest.TestCase):
    def test_a_key_names_a_pod_label_through_k8s_or_any(self):
        self.assertEqual(cp.label_name("app"), "app")
        self.assertEqual(cp.label_name("k8s:app"), "app")
        self.assertEqual(cp.label_name("any:app"), "app")

    def test_another_source_or_a_cilium_key_names_no_pod_label(self):
        self.assertIsNone(cp.label_name("reserved:host"))
        self.assertIsNone(cp.label_name("io.cilium.k8s.policy.serviceaccount"))
        self.assertIsNone(cp.label_name("k8s:io.cilium.k8s.namespace.labels.team"))

    def test_a_selector_is_scoped_to_its_namespace_unless_it_names_another(self):
        own = cp.read_selector({"matchLabels": {"app": "a"}}, "falco")
        other = cp.read_selector(
            {"matchLabels": {"k8s:io.kubernetes.pod.namespace": "otel-agent", "app": "a"}}, "falco"
        )
        self.assertEqual(
            own, cp.Selector("falco", {"matchLabels": {"app": "a"}, "matchExpressions": []})
        )
        self.assertEqual(other.namespace, "otel-agent")
        self.assertEqual(other.match["matchLabels"], {"app": "a"})
        self.assertEqual(str(other), "otel-agent {app=a}")

    def test_an_expression_is_read_with_its_source_dropped(self):
        read = cp.read_selector(
            {"matchExpressions": [{"key": "k8s:tier", "operator": "In", "values": ["web"]}]}, "n"
        )
        self.assertEqual(
            read.match["matchExpressions"], [{"key": "tier", "operator": "In", "values": ["web"]}]
        )

    def test_what_this_gate_cannot_read_is_named(self):
        cases: list[tuple[Any, str]] = [
            (None, "is not a selector"),
            (
                {"matchLabels": {}, "nodeSelector": {}},
                "sets nodeSelector, which this gate does not read",
            ),
            (
                {"matchLabels": {"reserved:host": ""}},
                "names reserved:host, which no pod template carries",
            ),
            (
                {
                    "matchExpressions": [
                        {"key": "k8s:io.kubernetes.pod.namespace", "operator": "In"}
                    ]
                },
                "has an expression on k8s:io.kubernetes.pod.namespace, which this gate does not read",
            ),
            (
                {
                    "matchExpressions": [
                        {"key": "io.cilium.k8s.policy.cluster", "operator": "Exists"}
                    ]
                },
                "has an expression on io.cilium.k8s.policy.cluster, which this gate does not read",
            ),
            (
                {"matchExpressions": ["app"]},
                "has an expression on app, which this gate does not read",
            ),
        ]
        for selector, want in cases:
            with self.subTest(selector=selector):
                self.assertEqual(cp.read_selector(selector, "n"), want)

    def test_a_selector_selects_by_namespace_and_labels(self):
        read = cp.read_selector({"matchLabels": dict(FALCO_LABELS)}, "falco")
        self.assertTrue(read.selects(pod(FALCO_LABELS)))
        self.assertFalse(read.selects(pod(FALCO_LABELS, namespace="other")))
        self.assertFalse(read.selects(pod({"app.kubernetes.io/name": "falco"})))
        self.assertTrue(cp.read_selector({}, "falco").selects(pod({})))


class Ports(unittest.TestCase):
    SERVED = (pod(FALCO_LABELS),)

    def problem(self, item: Any) -> str:
        return cp.port_problem("r", item, self.SERVED)[1]

    def test_a_port_the_selected_pods_serve_opens(self):
        self.assertEqual(
            cp.port_problem("r", {"port": "8765", "protocol": "TCP"}, self.SERVED), ("8765/TCP", "")
        )
        self.assertEqual(
            cp.port_problem("r", {"port": 8765, "protocol": "TCP"}, self.SERVED), ("8765/TCP", "")
        )
        self.assertEqual(
            cp.port_problem("r", {"port": "web", "protocol": "TCP"}, self.SERVED), ("web/TCP", "")
        )

    def test_port_0_a_missing_port_and_no_port_are_refused(self):
        self.assertEqual(
            self.problem({"port": "0", "protocol": "TCP"}),
            "r opens port 0, which Cilium reads as every port",
        )
        self.assertEqual(
            self.problem({"protocol": "TCP"}),
            "r has a port entry naming no port, which Cilium reads as every port",
        )
        self.assertEqual(
            self.problem({"port": "70000", "protocol": "TCP"}),
            "r opens port 70000, which is no port",
        )

    def test_a_protocol_must_be_named(self):
        for item in ({"port": "8765"}, {"port": "8765", "protocol": "ANY"}):
            with self.subTest(item=item):
                self.assertIn("Cilium reads a missing protocol as ANY", self.problem(item))

    def test_a_range_and_an_entry_that_is_not_one_are_refused(self):
        self.assertIn(
            "sets endPort on a port",
            self.problem({"port": "8765", "endPort": 8770, "protocol": "TCP"}),
        )
        self.assertEqual(self.problem("8765"), "r has a port entry that is not one")

    def test_a_port_a_selected_pod_does_not_serve_is_refused(self):
        self.assertIn(
            "8766/TCP, which DaemonSet falco/falco (s) does not serve",
            self.problem({"port": "8766", "protocol": "TCP"}),
        )

    def test_a_rule_names_every_port_it_opens(self):
        to_ports = [
            {"ports": [{"port": "8765", "protocol": "TCP"}, {"port": "web", "protocol": "TCP"}]}
        ]
        self.assertEqual(cp.ports_of("r", to_ports, self.SERVED), (["8765/TCP", "web/TCP"], []))

    def test_a_rule_without_ports_admits_every_one(self):
        no_ports: tuple[Any, ...] = (None, [], "8765")
        for to_ports in no_ports:
            with self.subTest(to_ports=to_ports):
                self.assertEqual(
                    cp.ports_of("r", to_ports, self.SERVED),
                    ([], ["r names no port, so it admits every one"]),
                )
        self.assertEqual(
            cp.ports_of("r", [{"ports": []}, "x"], self.SERVED),
            (
                [],
                [
                    "r has a toPorts entry naming no port, so it admits every one",
                    "r has a toPorts entry that is not one",
                ],
            ),
        )

    def test_a_toports_key_this_gate_does_not_hold_is_named_and_its_ports_still_read(self):
        opened, problems = cp.ports_of(
            "r",
            [{"ports": [{"port": "8765", "protocol": "TCP"}], "rules": {"http": []}}],
            self.SERVED,
        )
        self.assertEqual(opened, ["8765/TCP"])
        self.assertEqual(problems, ["r sets rules in toPorts, which this gate does not hold"])
        self.assertEqual(
            cp.ports_of("r", [{"ports": [{"port": "0", "protocol": "TCP"}]}], self.SERVED),
            ([], ["r opens port 0, which Cilium reads as every port"]),
        )


class Rules(unittest.TestCase):
    SELECTED = (pod(FALCO_LABELS, selector=FALCO_LABELS),)
    PODS = (
        pod(FALCO_LABELS, selector=FALCO_LABELS),
        pod(
            {"app.kubernetes.io/name": "k8s-metacollector"},
            owner="Deployment falco/falco-k8s-metacollector",
            selector={"app.kubernetes.io/name": "k8s-metacollector"},
        ),
        pod(AGENT_LABELS, namespace="otel-agent", owner=AGENT, selector=AGENT_LABELS),
    )

    def rule(self, body: Any, pods: Any = None) -> tuple[str, list[str], set[str]]:
        return cp.rule_problems("r", body, "falco", self.SELECTED, pods or self.PODS)

    def peer(self, labels: dict[str, str], pods: Any = None) -> tuple[str, list[str], set[str]]:
        body = {
            "fromEndpoints": [{"matchLabels": labels}],
            "toPorts": [{"ports": [{"port": "8765", "protocol": "TCP"}]}],
        }
        return self.rule(body, pods)

    def test_falcos_two_rules_admit_the_node_and_the_agent(self):
        host, agent = falco_spec()["ingress"]
        self.assertEqual(self.rule(host), ("host on 8765/TCP", [], set()))
        self.assertEqual(self.rule(agent), (f"{AGENT} on 8765/TCP", [], {AGENT}))

    def test_a_peer_admitting_two_workloads_is_refused(self):
        _, problems, workloads = self.peer({"k8s:io.kubernetes.pod.namespace": "falco"})
        self.assertEqual(
            workloads, {"DaemonSet falco/falco", "Deployment falco/falco-k8s-metacollector"}
        )
        self.assertEqual(
            problems,
            [
                "r has a peer, falco {}, that admits the pods of 2 workloads (DaemonSet falco/falco, "
                "Deployment falco/falco-k8s-metacollector). A peer admits one workload, by the "
                "labels its controller selects it by"
            ],
        )

    def test_a_peer_without_its_workloads_selector_labels_is_refused(self):
        _, problems, workloads = self.peer({"k8s:io.kubernetes.pod.namespace": "otel-agent"})
        self.assertEqual(workloads, {AGENT})
        self.assertEqual(
            problems,
            [
                f"r admits {AGENT} without the labels its controller selects it by "
                "(app.kubernetes.io/instance=otel-agent, app.kubernetes.io/name=opentelemetry-collector, "
                "component=agent-collector), so another workload carrying the peer's labels would "
                "be admitted too"
            ],
        )

    def test_a_workload_selecting_by_expression_is_refused(self):
        pods = (pod(AGENT_LABELS, namespace="otel-agent", owner=AGENT, unread="selects by x"),)
        _, problems, _ = self.peer({"k8s:io.kubernetes.pod.namespace": "otel-agent"}, pods)
        self.assertEqual(problems, [f"r admits {AGENT}, which selects by x"])

    def test_a_peer_of_an_owner_that_selects_no_pods_is_held_to_that_one_owner(self):
        pods = (pod(AGENT_LABELS, namespace="otel-agent", owner="Pod otel-agent/one"),)
        _, problems, workloads = self.peer({"k8s:io.kubernetes.pod.namespace": "otel-agent"}, pods)
        self.assertEqual((problems, workloads), ([], {"Pod otel-agent/one"}))

    def test_an_entity_past_the_node_is_refused(self):
        body = {
            "fromEntities": ["host", "all"],
            "toPorts": [{"ports": [{"port": "8765", "protocol": "TCP"}]}],
        }
        admits, problems, _ = self.rule(body)
        self.assertEqual(admits, "host on 8765/TCP")
        self.assertEqual(
            problems,
            [
                "r admits the all entity, which reaches past the node the pod runs on. host is the one entity a policy here admits"
            ],
        )

    def test_a_peer_no_pod_carries_admits_nothing(self):
        for labels in (
            {"k8s:io.kubernetes.pod.namespace": "otel-agent", "component": "gateway-collector"},
            {"k8s:io.kubernetes.pod.namespace": "monitoring", "component": "agent-collector"},
            {"component": "agent-collector"},  # scoped to the policy's own namespace
        ):
            with self.subTest(labels=labels):
                _, problems, _ = self.rule(
                    {
                        "fromEndpoints": [{"matchLabels": labels}],
                        "toPorts": [{"ports": [{"port": "8765", "protocol": "TCP"}]}],
                    }
                )
                self.assertEqual(len(problems), 1)
                self.assertIn("admits no pod", problems[0])

    def test_a_rule_naming_no_source_admits_every_one(self):
        _, problems, _ = self.rule({"toPorts": [{"ports": [{"port": "8765", "protocol": "TCP"}]}]})
        self.assertEqual(len(problems), 1)
        self.assertIn("names no source, so it admits every one", problems[0])

    def test_what_a_rule_sets_beyond_this_gate_is_named(self):
        self.assertEqual(self.rule("x"), ("", ["r is not a rule"], set()))
        _, problems, _ = self.rule(
            {
                "fromEntities": ["host"],
                "fromCIDR": ["0.0.0.0/0"],
                "toPorts": [{"ports": [{"port": "8765", "protocol": "TCP"}]}],
            }
        )
        self.assertEqual(problems, ["r sets fromCIDR, which this gate does not hold"])
        _, problems, _ = self.rule(
            {
                "fromEndpoints": [{"matchLabels": {"reserved:world": ""}}],
                "toPorts": [{"ports": [{"port": "8765", "protocol": "TCP"}]}],
            }
        )
        self.assertEqual(
            problems,
            [
                "r has a fromEndpoints selector that names reserved:world, which no pod template carries"
            ],
        )


class Policies(unittest.TestCase):
    PODS = (
        pod(FALCO_LABELS, cluster=FULL, selector=FALCO_LABELS),
        pod(AGENT_LABELS, namespace="otel-agent", owner=AGENT, cluster=FULL, selector=AGENT_LABELS),
    )

    def test_falcos_policy_holds(self):
        holds, problems = cp.policy_problems(placed(falco_spec(), FULL), self.PODS)
        self.assertEqual(problems, [])
        self.assertEqual(
            holds,
            "CiliumNetworkPolicy falco/falco (addons/security/falco-resources) selects DaemonSet falco/falco; "
            "admits host on 8765/TCP; DaemonSet otel-agent/otel-agent-agent on 8765/TCP",
        )

    def test_a_pod_on_clusters_the_policy_cannot_share_is_not_selected(self):
        _, problems = cp.policy_problems(placed(falco_spec(), FLOOR), self.PODS)
        self.assertEqual(len(problems), 3)
        self.assertIn("selects no pod", problems[0])
        self.assertIn("admits no pod", problems[1])
        self.assertIn(f"names {AGENT} in {cp.PEERS}, and no peer admits it", problems[2])

    def test_a_policy_naming_no_peer_workload_is_refused(self):
        _, problems = cp.policy_problems(placed(falco_spec(), FULL, peers=None), self.PODS)
        self.assertEqual(
            problems,
            [
                "CiliumNetworkPolicy falco/falco (addons/security/falco-resources) names no workload "
                f"its peers are written for. Set {cp.PEERS} to the ones meant, which would read "
                f"{AGENT} if those are they"
            ],
        )

    def test_a_peer_swapped_to_a_workload_the_policy_does_not_name_is_refused(self):
        own = {"k8s:io.kubernetes.pod.namespace": "falco", **FALCO_LABELS}
        ingress = [
            {
                "fromEndpoints": [{"matchLabels": own}],
                "toPorts": [{"ports": [{"port": "8765", "protocol": "TCP"}]}],
            }
        ]
        _, problems = cp.policy_problems(
            placed(falco_spec(ingress=ingress), FULL, peers=f" {AGENT}, ,"), self.PODS
        )
        name = "CiliumNetworkPolicy falco/falco (addons/security/falco-resources)"
        self.assertEqual(
            problems,
            [
                f"{name} admits DaemonSet falco/falco through a peer, and {cp.PEERS} does not name it",
                f"{name} names {AGENT} in {cp.PEERS}, and no peer admits it",
            ],
        )

    def test_a_selector_no_pod_carries_holds_nothing(self):
        spec = falco_spec(endpointSelector={"matchLabels": {"app.kubernetes.io/name": "falko"}})
        _, problems = cp.policy_problems(placed(spec), self.PODS)
        self.assertEqual(len(problems), 1)
        self.assertIn(
            "selects no pod: no pod template rendered beside it in falco {app.kubernetes.io/name=falko}",
            problems[0],
        )

    def test_an_unreadable_endpoint_selector_stops_the_reading(self):
        spec = falco_spec(endpointSelector={"matchLabels": {"reserved:host": ""}}, egress=[{}])
        _, problems = cp.policy_problems(placed(spec), self.PODS)
        self.assertEqual(len(problems), 2)
        self.assertIn("sets egress, which this gate does not hold", problems[0])
        self.assertIn("has an endpointSelector that names reserved:host", problems[1])

    def test_a_policy_without_ingress_holds_no_caller(self):
        absent: tuple[Any, ...] = ([], None)
        for ingress in absent:
            with self.subTest(ingress=ingress):
                _, problems = cp.policy_problems(
                    placed(falco_spec(ingress=ingress), peers=None), self.PODS
                )
                self.assertEqual(
                    problems,
                    [
                        "CiliumNetworkPolicy falco/falco (addons/security/falco-resources) has no ingress rule, "
                        "so it holds no caller to anything"
                    ],
                )


class Collecting(unittest.TestCase):
    def test_a_chart_policy_is_the_charts_and_its_pods_are_read(self):
        chart_policy = policy(**falco_spec())
        clusters, failures = cp.collect(
            [
                (
                    rendering(
                        "chart", "development", [chart_policy, daemonset("d", "n", {"a": "1"})]
                    ),
                    False,
                )
            ]
        )
        self.assertEqual(failures, [])
        self.assertEqual(clusters["development"].policies, [])
        self.assertEqual([p.owner for p in clusters["development"].pods], ["DaemonSet n/d"])

    def test_a_workloads_controller_selector_is_read_with_its_pods(self):
        by_expression = {
            "kind": "Deployment",
            "metadata": {"name": "e", "namespace": "n"},
            "spec": {
                "selector": {"matchExpressions": [{"key": "a", "operator": "Exists"}]},
                "template": {"spec": {"containers": [{"name": "c"}]}},
            },
        }
        bare = {
            "kind": "Pod",
            "metadata": {"name": "p", "namespace": "n"},
            "spec": {"containers": []},
        }
        service = {"kind": "Service", "metadata": {"name": "s"}, "spec": {"selector": {"a": "1"}}}
        # A selector beside a template that is not the object's own: not a
        # workload's, so its pods carry none.
        wrapped = {
            "kind": "Wrapper",
            "metadata": {"name": "w", "namespace": "n"},
            "spec": {
                "selector": {"matchLabels": {"a": "1"}},
                "jobTemplate": {"spec": {"template": {"spec": {"containers": [{"name": "c"}]}}}},
            },
        }
        unselected = {
            "kind": "Deployment",
            "metadata": {"name": "u", "namespace": "n"},
            "spec": {"template": {"spec": {"containers": [{"name": "c"}]}}},
        }
        work = [
            (
                rendering(
                    "a",
                    "development",
                    [
                        daemonset("d", "n", {"a": "1"}),
                        by_expression,
                        bare,
                        service,
                        unselected,
                        wrapped,
                    ],
                ),
                False,
            )
        ]
        clusters, _ = cp.collect(work)
        read = {p.owner: (p.selector, p.selector_unread) for p in clusters["development"].pods}
        self.assertEqual(
            read,
            {
                "DaemonSet n/d": ({"a": "1"}, ""),
                "Deployment n/e": (
                    None,
                    "selects its pods by expression, which this gate does not read",
                ),
                "Pod n/p": (None, ""),
                "Deployment n/u": (None, ""),
                "Wrapper n/w": (None, ""),
            },
        )

    def test_a_source_for_every_environment_lands_in_each_and_a_skip_in_none(self):
        work = [
            (rendering("a", "development", [daemonset("d", "n", {})]), False),
            (rendering("b", "staging", [daemonset("e", "n", {})]), False),
            (rendering("c", cp.rd.EVERY_ENVIRONMENT, [policy(**falco_spec())]), True),
            (rendering("d", "production", [], message="no env delta"), False),
        ]
        clusters, _ = cp.collect(work)
        self.assertEqual(sorted(clusters), ["development", "staging"])
        self.assertEqual([len(c.policies) for _, c in sorted(clusters.items())], [1, 1])

    def test_an_object_without_a_namespace_lands_in_its_sources_destination(self):
        clusters, _ = cp.collect(
            [
                (
                    rendering(
                        "a", "development", [daemonset("d", None, {}), "text"], namespace="dest"
                    ),
                    False,
                )
            ]
        )
        self.assertEqual(clusters["development"].pods[0].namespace, "dest")

    def test_a_render_that_failed_is_reported(self):
        _, failures = cp.collect(
            [(rendering("a", "development", [], ok=False, message="boom"), False)]
        )
        self.assertEqual(failures, ["x a (development) did not render: boom"])


class Sources(unittest.TestCase):
    def test_an_in_tree_overlay_is_written_and_a_chart_is_not(self):
        overlay = rendering("addons/security/falco-resources", "staging", [])
        chart = rendering("addons/security/falco", "staging", [])
        with (
            mock.patch.object(
                cp.rd,
                "kustomize_sources",
                return_value={"addons/security/falco-resources/overlays/staging": ({}, "")},
            ),
            mock.patch.object(cp.rd, "renderings", return_value=[overlay, chart]),
        ):
            self.assertEqual(cp.sources(), [(overlay, True), (chart, False)])


class Checking(unittest.TestCase):
    def test_falcos_policy_over_its_pods_passes(self):
        rc, out, _ = quiet(cp.check, lambda: fleet(policy(**falco_spec())))
        self.assertEqual(rc, 0)
        self.assertIn("development: CiliumNetworkPolicy falco/falco", out)
        self.assertIn("Every one of the 1 selects pods that exist", out)

    def test_a_finding_fails_the_run_and_names_the_environment(self):
        rc, _, err = quiet(
            cp.check,
            lambda: fleet(policy(**falco_spec(endpointSelector={"matchLabels": {"app": "x"}}))),
        )
        self.assertEqual(rc, 1)
        self.assertIn("1 Cilium policy problem(s):", err)
        self.assertIn("  - development: CiliumNetworkPolicy falco/falco", err)

    def test_what_cannot_be_read_is_a_refusal_not_a_verdict(self):
        refused = [(rendering("a", "development", [], refused="a lands by a cluster label"), True)]
        rc, out, _ = quiet(cp.check, lambda: refused)
        self.assertEqual((rc, out), (2, "Cannot run: a lands by a cluster label\n"))
        failed = [(rendering("a", "development", [], ok=False, message="boom"), True)]
        rc, out, _ = quiet(cp.check, lambda: failed)
        self.assertEqual(rc, 2)
        self.assertIn("x a (development) did not render: boom", out)
        rc, out, _ = quiet(
            cp.check, lambda: fleet({"kind": "ConfigMap", "metadata": {"name": "c"}})
        )
        self.assertEqual(rc, 2)
        self.assertIn("held no CiliumNetworkPolicy the catalog writes", out)

    def test_main_checks_every_source(self):
        with mock.patch.object(cp, "check", return_value=0) as check:
            self.assertEqual(cp.main([]), 0)
        check.assert_called_once_with(cp.sources)


if __name__ == "__main__":
    unittest.main()
