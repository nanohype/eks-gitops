"""Unit tests for the Pod Security gate's verdict.

The gate decides whether every namespace the catalog creates enforces a Pod
Security level and whether every pod the fleet renders is admitted at it. It
reaches a chart registry and builds a Go program, so the positive-control sweep
exempts it, and these tests are the proof that it says anything.

Each branch below is one where a wrong answer reads like a pass:
- a namespace two Applications label differently;
- a Namespace an Application ships while another writes its metadata;
- a runtime pod whose namespace no longer admits it;
- a pin newer than the checks that judged it.

Everything here is offline. The Go program, helm and kustomize are replaced at
the gate's own boundaries, and what the Go program answers is supplied in the
shapes it writes. scripts/podsecurity carries its own tests for how it renders
and evaluates.
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import subprocess
import tempfile
import textwrap
import unittest
from unittest import mock

from gateloader import load

gate = load("check-pod-security")

V = "v1.36"

# The kinds `podsecurity kinds` names: those the PodSecurity admission plugin
# reads a pod template from.
KINDS = frozenset(
    {
        "CronJob",
        "DaemonSet",
        "Deployment",
        "Job",
        "Pod",
        "PodTemplate",
        "ReplicaSet",
        "ReplicationController",
        "StatefulSet",
    }
)
KINDS_ANSWER = {"kinds": [{"apiVersion": "v1", "kind": k} for k in sorted(KINDS)]}


def quietly(fn, *args, **kwargs):
    """Run a gate function that narrates to stdout, returning its verdict."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        result = fn(*args, **kwargs)
    return result, buf.getvalue()


def labels(enforce="baseline", version=V, **override):
    """The six Pod Security labels, as the catalog writes them."""
    out = {
        "pod-security.kubernetes.io/enforce": enforce,
        "pod-security.kubernetes.io/enforce-version": version,
        "pod-security.kubernetes.io/warn": "restricted",
        "pod-security.kubernetes.io/warn-version": version,
        "pod-security.kubernetes.io/audit": "restricted",
        "pod-security.kubernetes.io/audit-version": version,
    }
    for key, value in override.items():
        full = f"pod-security.kubernetes.io/{key.replace('_', '-')}"
        if value is None:
            out.pop(full, None)
        else:
            out[full] = value
    return out


def app(where="a.yaml: x", namespace="ns", creates=True, lab=None, annotations=None):
    return gate.Application(
        where=where,
        namespace=namespace,
        creates=creates,
        labels=lab,
        annotations=annotations or {},
    )


def manifest(name="ns", owner="chart@1", where=None, lab=None, annotations=None):
    return gate.Manifest(
        where=where or f"{owner} (staging)",
        owner=owner,
        name=name,
        labels=lab if lab is not None else labels(),
        annotations=annotations or {},
    )


def doc(obj, what="chart@1 (staging)", owner="chart@1"):
    return gate.Doc(what, owner, obj)


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(["x"], returncode, stdout, stderr)


def pod(namespace="ns", name="p", kind="Deployment", api="apps/v1"):
    return {"apiVersion": api, "kind": kind, "metadata": {"name": name, "namespace": namespace}}


class AppsetsUnderATemporaryRoot(unittest.TestCase):
    """A scratch catalog whose applicationsets/ the gate reads."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        (self.root / "applicationsets" / "opt-in").mkdir(parents=True)
        for name, value in (
            ("REPO_ROOT", self.root),
            ("APPSET_DIR", self.root / "applicationsets"),
        ):
            patcher = mock.patch.object(gate, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text))


class RenderRequests(AppsetsUnderATemporaryRoot):
    """One `render` item per element, carrying only the fields the gate reads."""

    def test_each_element_is_one_item_with_the_template_fields_it_reads(self):
        self.write(
            "applicationsets/multi.yaml",
            """\
            apiVersion: argoproj.io/v1alpha1
            kind: ApplicationSet
            spec:
              goTemplate: true
              goTemplateOptions: ["missingkey=error"]
              templatePatch: "spec: {}"
              generators:
                - matrix:
                    generators:
                      - clusters: {}
                      - list:
                          elements:
                            - {appName: a, namespace: n1}
                            - {app: b, namespace: n2}
                            - {namespace: n3}
              template:
                spec:
                  destination: {server: https://x, namespace: '{{ .namespace }}'}
                  syncPolicy:
                    automated: {prune: true}
                    syncOptions: [CreateNamespace=true]
                    managedNamespaceMetadata: {labels: {k: v}}
            """,
        )
        items, names, problems = gate.render_requests()
        self.assertEqual(problems, [])
        self.assertEqual(
            names,
            [
                "applicationsets/multi.yaml: a",
                "applicationsets/multi.yaml: b",
                "applicationsets/multi.yaml: element 2",
            ],
        )
        self.assertEqual([i["id"] for i in items], ["0", "1", "2"])
        first = items[0]
        self.assertEqual(first["options"], ["missingkey=error"])
        self.assertEqual(first["params"], {"appName": "a", "namespace": "n1"})
        self.assertEqual(first["patch"], "spec: {}")
        self.assertEqual(
            first["spec"],
            {
                "destination": {"namespace": "{{ .namespace }}"},
                "syncPolicy": {
                    "syncOptions": ["CreateNamespace=true"],
                    "managedNamespaceMetadata": {"labels": {"k": "v"}},
                },
            },
            "only the namespace and the two sync fields go, never server or automated",
        )

    def test_an_appset_with_no_list_is_one_item_named_by_its_file(self):
        self.write(
            "applicationsets/opt-in/single.yaml",
            """\
            kind: ApplicationSet
            spec:
              goTemplate: true
              generators: [{git: {}}]
              template: {spec: {destination: {server: https://x}}}
            """,
        )
        items, names, problems = gate.render_requests()
        self.assertEqual(names, ["applicationsets/opt-in/single.yaml"])
        self.assertEqual(items[0]["params"], {})
        self.assertEqual(items[0]["spec"], {}, "no namespace, no sync policy: nothing to send")
        self.assertEqual((items[0]["options"], items[0]["patch"]), ([], ""))
        self.assertEqual(problems, [])

    def test_what_is_not_an_applicationset_is_skipped(self):
        self.write("applicationsets/empty.yaml", "")
        self.write("applicationsets/cm.yaml", "kind: ConfigMap\n")
        self.assertEqual(gate.render_requests(), ([], [], []))

    def test_an_appset_without_gotemplate_cannot_be_read(self):
        self.write(
            "applicationsets/legacy.yaml", "kind: ApplicationSet\nspec: {template: {spec: {}}}\n"
        )
        items, _, problems = gate.render_requests()
        self.assertEqual(items, [])
        self.assertEqual(len(problems), 1)
        self.assertIn("applicationsets/legacy.yaml: goTemplate is not on", problems[0])


class ReadingWhatRendered(unittest.TestCase):
    """`applications` turns the render response into what judge_labels reads."""

    def test_a_rendered_item_and_an_unrendered_one(self):
        response = {
            "items": [
                {"id": "0", "error": "execute: map has no entry for key podSecurity"},
                {
                    "id": "1",
                    "spec": {
                        "destination": {"namespace": "falco"},
                        "syncPolicy": {
                            "syncOptions": ["CreateNamespace=true", "ServerSideApply=true"],
                            "managedNamespaceMetadata": {
                                "labels": {"a": "b"},
                                "annotations": {"c": "d"},
                            },
                        },
                    },
                },
                {"id": "2", "spec": {"syncPolicy": {"managedNamespaceMetadata": {}}}},
                {"id": "3", "spec": {}},
            ]
        }
        apps, problems = gate.applications(response, ["zero", "one", "two", "three"])
        self.assertEqual(
            problems, ["zero: does not render: execute: map has no entry for key podSecurity"]
        )
        one, two, three = apps
        self.assertEqual(
            (one.where, one.namespace, one.creates, one.labels, one.annotations),
            ("one", "falco", True, {"a": "b"}, {"c": "d"}),
        )
        self.assertEqual((two.namespace, two.creates, two.labels), ("", False, {}))
        self.assertIsNone(three.labels, "no managedNamespaceMetadata is not an empty one")

    def test_an_empty_response_is_nothing(self):
        self.assertEqual(gate.applications({}, []), ([], []))


class TheSixLabels(unittest.TestCase):
    def test_the_catalogs_labels_are_clean(self):
        self.assertEqual(gate.label_problems(labels()), [])
        self.assertEqual(gate.label_problems(labels("privileged")), [])

    def test_each_missing_label_is_named(self):
        problems = gate.label_problems(labels(warn=None, audit_version=None))
        self.assertEqual(
            problems,
            ["no pod-security.kubernetes.io/warn", "no pod-security.kubernetes.io/audit-version"],
        )

    def test_a_label_that_is_no_mode(self):
        lab = labels()
        lab["pod-security.kubernetes.io/enforce-mode"] = "x"
        lab["team"] = "platform"
        self.assertEqual(
            gate.label_problems(lab),
            ["pod-security.kubernetes.io/enforce-mode is not a Pod Security label"],
        )

    def test_an_enforce_that_is_no_level(self):
        self.assertEqual(
            gate.label_problems(labels("strict")),
            ["enforce is 'strict', not one of privileged, baseline, restricted"],
        )

    def test_warn_and_audit_are_restricted(self):
        problems = gate.label_problems(labels(warn="baseline", audit="privileged"))
        self.assertEqual(len(problems), 2)
        self.assertIn("warn is 'baseline'", problems[0])
        self.assertIn("audit is 'privileged'", problems[1])

    def test_the_three_versions_agree(self):
        problems = gate.label_problems(labels(warn_version="v1.35"))
        self.assertEqual(problems, ["the three -version labels differ: v1.35, v1.36"])

    def test_a_floating_namespace_may_omit_all_three_versions(self):
        unpinned = labels(enforce_version=None, warn_version=None, audit_version=None)
        self.assertEqual(gate.label_problems(unpinned, floating=True), [])
        self.assertEqual(len(gate.label_problems(unpinned)), 3, "not when it is not floating")

    def test_a_floating_namespace_that_pins_one_version_pins_all_three(self):
        partly = labels(warn_version=None, audit_version=None)
        self.assertEqual(
            gate.label_problems(partly, floating=True),
            [
                "no pod-security.kubernetes.io/warn-version",
                "no pod-security.kubernetes.io/audit-version",
            ],
        )


class JudgingTheLabels(unittest.TestCase):
    """Every source of a namespace's labels, held to one set and to the rules."""

    def setUp(self):
        # No namespace floats unless a test names one.
        self.enterContext(mock.patch.dict(gate.FLOATING_VERSION, clear=True))

    def test_applications_that_agree_label_their_namespace(self):
        problems, levels = gate.judge_labels(
            [app("a", "monitoring", lab=labels()), app("b", "monitoring", lab=labels())], []
        )
        self.assertEqual(problems, [])
        self.assertEqual(levels, {"monitoring": ("baseline", V)})

    def test_applications_that_disagree_fight_under_one_field_manager(self):
        problems, _ = gate.judge_labels(
            [
                app("a", "monitoring", lab=labels()),
                app("b", "monitoring", lab=labels("privileged")),
            ],
            [],
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("monitoring: b writes", problems[0])
        self.assertIn("each sync removes what the other set", problems[0])

    def test_annotations_count_too(self):
        problems, _ = gate.judge_labels(
            [
                app("a", "ns", lab=labels()),
                app("b", "ns", lab=labels(), annotations={"x": "y"}),
            ],
            [],
        )
        self.assertEqual(len(problems), 1)

    def test_metadata_without_createnamespace_is_ignored_by_argocd(self):
        problems, levels = gate.judge_labels([app("a", "ns", creates=False, lab=labels())], [])
        self.assertEqual(levels, {})
        self.assertIn("without CreateNamespace=true, so ArgoCD writes none of it", problems[0])

    def test_an_application_that_creates_no_namespace_says_nothing(self):
        problems, levels = gate.judge_labels(
            [app("a", "ns", creates=False), app("b", "", creates=True)], []
        )
        self.assertEqual((problems, levels), ([], {}))

    def test_kube_system_is_left_as_eks_leaves_it(self):
        problems, levels = gate.judge_labels(
            [app("a", "kube-system"), app("b", "kube-system", lab=labels())], []
        )
        self.assertEqual(levels, {})
        self.assertEqual(len(problems), 1)
        self.assertIn("b: writes labels onto kube-system", problems[0])

    def test_a_namespace_created_unlabelled_is_named(self):
        problems, _ = gate.judge_labels([app("a", "keda")], [])
        self.assertEqual(problems, ["a: creates keda with no Pod Security labels"])

    def test_a_shipped_namespace_is_labelled_by_its_manifest_alone(self):
        problems, levels = gate.judge_labels(
            [app("creates", "grafana-operator")], [manifest("grafana-operator", "dashboards/base")]
        )
        self.assertEqual(problems, [])
        self.assertEqual(levels, {"grafana-operator": ("baseline", V)})

    def test_metadata_written_over_a_shipped_namespace_strips_its_tracking(self):
        problems, _ = gate.judge_labels(
            [app("writer", "grafana-operator", lab=labels())],
            [manifest("grafana-operator", "dashboards/base")],
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("writer: writes grafana-operator's metadata", problems[0])
        self.assertIn("ships (dashboards/base)", problems[0])

    def test_one_owner_in_every_environment_is_one_source(self):
        problems, levels = gate.judge_labels(
            [],
            [
                manifest("cilium-secrets", "cilium@1", where="cilium@1 (development)"),
                manifest("cilium-secrets", "cilium@1", where="cilium@1 (production)"),
            ],
        )
        self.assertEqual(problems, [])
        self.assertEqual(levels, {"cilium-secrets": ("baseline", V)})

    def test_an_owner_whose_environments_disagree(self):
        problems, _ = gate.judge_labels(
            [],
            [
                manifest("ns", "c@1", where="c@1 (development)"),
                manifest("ns", "c@1", where="c@1 (production)", lab=labels("privileged")),
            ],
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("a namespace's level is the same in every environment", problems[0])

    def test_two_owners_of_one_namespace(self):
        problems, _ = gate.judge_labels([], [manifest("ns", "a@1"), manifest("ns", "b@1")])
        self.assertIn("its Namespace is shipped by 2 owners (a@1, b@1)", problems[0])

    def test_shipping_kube_system(self):
        problems, levels = gate.judge_labels([], [manifest("kube-system", "c@1")])
        self.assertEqual(problems, ["c@1: ships kube-system, EKS's own namespace"])
        self.assertEqual(levels, {})

    def test_bad_labels_give_no_level(self):
        problems, levels = gate.judge_labels([app("a", "ns", lab=labels("strict"))], [])
        self.assertEqual(levels, {})
        self.assertEqual(
            problems, ["ns (a): enforce is 'strict', not one of privileged, baseline, restricted"]
        )

    def test_every_namespace_pins_one_version(self):
        problems, _ = gate.judge_labels(
            [app("a", "one", lab=labels()), app("b", "two", lab=labels(version="v1.35"))], []
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("the namespaces pin 2 versions (v1.35, v1.36)", problems[0])

    def test_a_floating_namespace_reads_as_latest(self):
        unpinned = labels("restricted", enforce_version=None, warn_version=None, audit_version=None)
        with mock.patch.object(gate, "FLOATING_VERSION", {"eval-runner": "why"}):
            problems, levels = gate.judge_labels(
                [app("a", "monitoring", lab=labels())],
                [manifest("eval-runner", "op@1", lab=unpinned)],
            )
        self.assertEqual(problems, [])
        self.assertEqual(levels["eval-runner"], ("restricted", gate.LATEST))

    def test_a_floating_entry_nothing_ships_is_stale(self):
        with mock.patch.object(gate, "FLOATING_VERSION", {"gone": "why"}):
            problems, _ = gate.judge_labels([], [])
        self.assertEqual(
            problems, ["gone: on FLOATING_VERSION, and nothing in the catalog ships it"]
        )

    def test_a_floating_entry_whose_labels_now_pin_is_stale(self):
        with mock.patch.object(gate, "FLOATING_VERSION", {"ns": "why"}):
            problems, _ = gate.judge_labels([], [manifest("ns", "op@1")])
        self.assertEqual(len(problems), 1)
        self.assertIn("ns: on FLOATING_VERSION, and its labels pin a version now", problems[0])

    def test_a_floating_entry_with_bad_labels_is_stale_and_named(self):
        with mock.patch.object(gate, "FLOATING_VERSION", {"ns": "why"}):
            problems, levels = gate.judge_labels([], [manifest("ns", "op@1", lab=labels("strict"))])
        self.assertEqual(levels, {})
        self.assertEqual(len(problems), 2, "the bad label and the stale entry")


class TheFleet(unittest.TestCase):
    def test_prepared_keeps_owner_and_backfills_namespaces(self):
        render = mock.Mock(
            what="x@1 (staging)",
            owner="x@1",
            namespace="monitoring",
            text="kind: Deployment\nmetadata: {name: d}\n---\nkind: Namespace\nmetadata: {name: n}\n",
        )
        docs, landed = gate.prepared([render], KINDS)
        self.assertEqual(landed, {"monitoring"})
        self.assertEqual([d.owner for d in docs], ["x@1", "x@1"])
        self.assertEqual(docs[0].obj["metadata"]["namespace"], "monitoring")

    def test_prepared_backfills_every_kind_the_plugin_reads(self):
        # PodTemplate carries a template the plugin reads, and no Kyverno
        # policy matches it: the namespace it lands in is still covered.
        render = mock.Mock(
            what="x@1 (staging)",
            owner="x@1",
            namespace="monitoring",
            text="kind: PodTemplate\napiVersion: v1\nmetadata: {name: t}\n",
        )
        docs, landed = gate.prepared([render], KINDS)
        self.assertEqual(landed, {"monitoring"})
        self.assertEqual(docs[0].obj["metadata"]["namespace"], "monitoring")
        self.assertNotIn("PodTemplate", gate.admission.WORKLOAD_KINDS)

    def test_only_namespaces_become_manifests(self):
        docs = [
            doc(
                {
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {"name": "n", "labels": {"a": 1}},
                }
            ),
            doc({"apiVersion": "v1", "kind": "Namespace"}),
            doc({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "n"}}),
            doc({"apiVersion": "v2", "kind": "Namespace"}),
        ]
        out = gate.namespace_manifests(docs)
        self.assertEqual(
            [(m.name, m.labels, m.owner) for m in out],
            [("n", {"a": "1"}, "chart@1"), ("None", {}, "chart@1")],
        )

    def test_coverage_names_a_landed_namespace_with_no_level(self):
        self.assertEqual(
            gate.coverage_problems(["kube-system", "ok", "bare"], {"ok": ("baseline", V)}),
            ["bare: the fleet lands workloads here, and nothing gives it a Pod Security level"],
        )

    def test_admits_orders_the_levels(self):
        self.assertTrue(gate.admits("privileged", "restricted"))
        self.assertTrue(gate.admits("baseline", "baseline"))
        self.assertFalse(gate.admits("baseline", "privileged"))
        self.assertFalse(gate.admits("restricted", "baseline"))


class RuntimePods(unittest.TestCase):
    def judge(self, pods, levels):
        with mock.patch.object(gate, "RUNTIME_PODS", tuple(pods)):
            return gate.runtime_problems(levels)

    def test_the_shipped_list_holds_against_the_shipped_levels(self):
        levels = {
            "trivy-system": ("privileged", V),
            "velero": ("privileged", V),
            "eval-runner": ("restricted", gate.LATEST),
        }
        problems, shown = gate.runtime_problems(levels)
        self.assertEqual(problems, [])
        self.assertEqual([p.namespace for p in shown], [gate.admission.RUNTIME_POD_NAMESPACE])

    def test_a_namespace_lowered_below_what_its_runtime_pods_need(self):
        p = gate.RuntimePod("node collectors", "trivy-system", "privileged", "host paths")
        problems, shown = self.judge([p], {"trivy-system": ("baseline", V)})
        self.assertEqual(
            problems,
            ["trivy-system enforces baseline, and node collectors need privileged: host paths"],
        )
        self.assertEqual(shown, [])

    def test_a_level_below_privileged_must_be_shown(self):
        p = gate.RuntimePod("steps", "ns", "baseline", "why")
        problems, _ = self.judge([p], {"ns": ("baseline", V)})
        self.assertIn("said to need baseline, with no manifest to show it", problems[0])

    def test_a_shown_pod_is_evaluated(self):
        p = gate.RuntimePod("steps", "ns", "baseline", "why", manifest="kind: Pod\n")
        problems, shown = self.judge([p], {"ns": ("privileged", V)})
        self.assertEqual((problems, shown), ([], [p]))

    def test_needs_must_be_a_level(self):
        problems, _ = self.judge([gate.RuntimePod("x", "ns", "strict", "why")], {})
        self.assertEqual(problems, ["x: needs 'strict', not a Pod Security level"])

    def test_a_namespace_the_catalog_does_not_label_needs_a_restricted_pod(self):
        for p in (
            gate.RuntimePod("x", "elsewhere", "restricted", "why"),
            gate.RuntimePod("x", "elsewhere", "baseline", "why", manifest="kind: Pod\n"),
        ):
            problems, _ = self.judge([p], {})
            self.assertEqual(len(problems), 1, p)
            self.assertIn("which this catalog does not label", problems[0])
        ok = gate.RuntimePod("x", "elsewhere", "restricted", "why", manifest="kind: Pod\n")
        self.assertEqual(self.judge([ok], {}), ([], [ok]))


class PodsThatMustNotExist(unittest.TestCase):
    def test_the_api_group_is_compared_whole(self):
        """A group that only begins with the one meant is another group, and a
        beta version of the one meant is the same group."""
        problems = gate.absent_runtime_problems(
            [
                doc(
                    {
                        "apiVersion": "gateway.networking.k8s.io/v1beta1",
                        "kind": "Gateway",
                        "metadata": {"name": "beta"},
                    }
                ),
                doc({"apiVersion": "gateway.networking.k8s.io.example.com/v1", "kind": "Gateway"}),
                doc(
                    {
                        "apiVersion": "cert-manager.io.example.com/v1",
                        "kind": "Issuer",
                        "spec": {"acme": {"solvers": [{"http01": {}}]}},
                    }
                ),
            ]
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("renders Gateway beta", problems[0])

    def test_a_gateway_lands_a_proxy_where_the_catalog_cannot_see_it(self):
        problems = gate.absent_runtime_problems(
            [
                doc(
                    {
                        "apiVersion": "gateway.networking.k8s.io/v1",
                        "kind": "Gateway",
                        "metadata": {"name": "g"},
                    }
                ),
                doc({"apiVersion": "example.com/v1", "kind": "Gateway"}),
            ]
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("renders Gateway g", problems[0])

    def test_an_http01_issuer_creates_solver_pods(self):
        problems = gate.absent_runtime_problems(
            [
                doc(
                    {
                        "apiVersion": "cert-manager.io/v1",
                        "kind": "ClusterIssuer",
                        "metadata": {"name": "le"},
                        "spec": {"acme": {"solvers": [{"dns01": {}}, {"http01": {}}]}},
                    }
                ),
                doc(
                    {
                        "apiVersion": "cert-manager.io/v1",
                        "kind": "Issuer",
                        "spec": {"acme": {"solvers": ["x", {"dns01": {}}]}},
                    }
                ),
                doc(
                    {
                        "apiVersion": "cert-manager.io/v1",
                        "kind": "Issuer",
                        "spec": {"selfSigned": {}},
                    }
                ),
                doc({"apiVersion": "cert-manager.io/v1", "kind": "Issuer"}),
                doc(
                    {
                        "apiVersion": "example.com/v1",
                        "kind": "Issuer",
                        "spec": {"acme": {"solvers": [{"http01": {}}]}},
                    }
                ),
            ]
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("ClusterIssuer le solves HTTP-01", problems[0])


class KustomizeRoots(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        patcher = mock.patch.object(gate, "REPO_ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_every_kustomization_under_the_three_trees(self):
        for rel in (
            "addons/x/y/base",
            "addons/x/y/overlays/dev",
            "dashboards/base",
            "catalog/z",
            "policies/p",
        ):
            (self.root / rel).mkdir(parents=True)
            (self.root / rel / "kustomization.yaml").write_text("{}\n")
        found = [p.relative_to(self.root).as_posix() for p in gate.kustomize_roots()]
        self.assertEqual(
            found, ["addons/x/y/base", "addons/x/y/overlays/dev", "dashboards/base", "policies/p"]
        )

    def test_covered_roots_follow_the_shared_renderers_list(self):
        with mock.patch.object(
            gate.admission,
            "KUSTOMIZE_WORKLOADS",
            [("dashboards/base", "g", False), ("addons/a/b", "b", True)],
        ):
            covered = gate.covered_roots()
        self.assertIn("dashboards/base", covered)
        self.assertIn("addons/a/b/base", covered)
        self.assertIn("addons/a/b/overlays/hub", covered)
        self.assertNotIn("dashboards/base/base", covered)

    def build(self, answers, roots):
        def run(cmd, **_):
            return answers[pathlib.Path(cmd[-1]).relative_to(self.root).as_posix()]

        with (
            mock.patch.object(gate.gatelib, "run", run),
            mock.patch.object(
                gate.admission, "KUSTOMIZE_WORKLOADS", [("dashboards/base", "g", False)]
            ),
        ):
            return quietly(gate.kustomize_problems, [self.root / r for r in roots], KINDS)

    def test_a_root_outside_the_renderer_that_renders_pods_is_named(self):
        (problems, docs), _ = self.build(
            {
                "dashboards/base": completed(stdout="kind: CronJob\n---\nkind: Namespace\n"),
                "addons/x/overlays/dev": completed(
                    stdout="kind: Deployment\n---\nkind: Namespace\n---\n"
                ),
                "policies/p": completed(stdout="kind: ValidatingPolicy\n"),
            },
            ["dashboards/base", "addons/x/overlays/dev", "policies/p"],
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("addons/x/overlays/dev: renders Deployment, Namespace", problems[0])
        self.assertEqual(len(docs), 5)
        self.assertEqual(docs[0].owner, "dashboards/base")

    def test_a_root_that_does_not_build_stops_the_gate(self):
        with self.assertRaises(SystemExit) as raised:
            self.build({"policies/p": completed(1, stderr="bad")}, ["policies/p"])
        self.assertEqual(raised.exception.code, gate.gatelib.CANNOT_RUN)


class TheGoProgram(unittest.TestCase):
    def test_a_build_that_fails_stops_the_gate(self):
        with (
            mock.patch.object(gate.gatelib, "run", return_value=completed(1, stderr="no go.sum")),
            self.assertRaises(SystemExit) as raised,
        ):
            quietly(gate.build_program, pathlib.Path("/tmp/x"))
        self.assertEqual(raised.exception.code, gate.gatelib.CANNOT_RUN)

    def test_a_build_names_its_binary(self):
        with mock.patch.object(gate.gatelib, "run", return_value=completed()) as run:
            binary = gate.build_program(pathlib.Path("/tmp/x"))
        self.assertEqual(binary, pathlib.Path("/tmp/x/podsecurity"))
        self.assertEqual(run.call_args.kwargs["cwd"], gate.PROGRAM_DIR)

    def test_a_call_answers_its_json(self):
        with mock.patch.object(
            gate.gatelib, "run", return_value=completed(stdout='{"items": []}')
        ) as run:
            self.assertEqual(gate.call(pathlib.Path("p"), "render", {"when": 1}), {"items": []})
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), {"when": 1})

    def test_a_request_holding_a_timestamp_is_sent_as_text(self):
        import datetime

        with mock.patch.object(gate.gatelib, "run", return_value=completed(stdout="{}")) as run:
            gate.call(pathlib.Path("p"), "evaluate", {"at": datetime.date(2026, 1, 2)})
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), {"at": "2026-01-02"})

    def test_a_call_that_does_not_answer_stops_the_gate(self):
        for answer in (
            completed(2, stderr="read the request"),
            completed(stdout="not json"),
            completed(stdout="[1]"),
        ):
            with (
                mock.patch.object(gate.gatelib, "run", return_value=answer),
                self.assertRaises(SystemExit) as raised,
            ):
                quietly(gate.call, pathlib.Path("p"), "render", {})
            self.assertEqual(raised.exception.code, gate.gatelib.CANNOT_RUN, answer)


class TheKinds(unittest.TestCase):
    def test_the_kinds_are_the_ones_named(self):
        self.assertEqual(gate.pod_kinds(KINDS_ANSWER), KINDS)

    def test_an_answer_naming_no_kind_stops_the_gate(self):
        answers: tuple[dict[str, object], ...] = ({}, {"kinds": []}, {"kinds": "Pod"})
        for answer in answers:
            with self.subTest(answer=answer):
                with self.assertRaises(SystemExit) as raised:
                    quietly(gate.pod_kinds, answer)
                self.assertEqual(raised.exception.code, gate.gatelib.CANNOT_RUN)

    def test_an_entry_naming_no_kind_stops_the_gate(self):
        for entry in ({"apiVersion": "v1"}, {"kind": ""}, {"kind": 7}, "Pod"):
            with self.subTest(entry=entry):
                with self.assertRaises(SystemExit) as raised:
                    quietly(gate.pod_kinds, {"kinds": [{"kind": "Pod"}, entry]})
                self.assertEqual(raised.exception.code, gate.gatelib.CANNOT_RUN)


class TheVerdicts(unittest.TestCase):
    def test_a_pin_newer_than_the_library(self):
        levels = {
            "a": ("baseline", "v1.37"),
            "b": ("baseline", V),
            "c": ("restricted", gate.LATEST),
        }
        problems = gate.library_problems("v0.36.7", levels)
        self.assertEqual(len(problems), 1)
        self.assertIn(
            "pin v1.37, newer than the checks k8s.io/pod-security-admission v0.36.7", problems[0]
        )
        self.assertEqual(gate.library_problems("v0.37.0", levels), [])

    def test_a_library_version_that_is_not_one(self):
        self.assertIn("not k8s.io's v0.N.M", gate.library_problems("unknown", {})[0])

    def test_subjects_are_distinct_workloads_in_labelled_namespaces(self):
        levels = {"ns": ("baseline", V)}
        docs = [
            doc(pod()),
            doc(pod(), what="chart@1 (production)"),
            doc(pod(name="q")),
            doc(pod(namespace="kube-system")),
            doc(pod(kind="ConfigMap", api="v1")),
            doc({"apiVersion": "v1", "kind": "Pod"}),
        ]
        out, names = gate.subjects(docs, levels, KINDS)
        self.assertEqual([s["id"] for s in out], ["0", "1"])
        self.assertEqual(out[0]["level"], "baseline")
        self.assertEqual(out[0]["version"], V)
        self.assertEqual(names[0], "Deployment/p in ns (chart@1 (staging)), at baseline:v1.36")

    def test_each_refused_or_unjudged_subject_is_a_finding(self):
        problems, judged = gate.verdict_problems(
            {
                "library": "v0.36.7",
                "results": [
                    {"id": "0", "allowed": True},
                    {"id": "1", "allowed": False, "forbidden": 'hostPath volumes (volume "v")'},
                    {"id": "2", "error": "no pod template"},
                ],
            },
            ["zero", "one", "two"],
        )
        self.assertEqual(judged, 3)
        self.assertEqual(
            problems,
            ['one: refused: hostPath volumes (volume "v")', "two: not judged: no pod template"],
        )

    def test_an_answer_with_no_results_judged_nothing(self):
        self.assertEqual(gate.verdict_problems({}, []), ([], 0))

    def test_report(self):
        ok, out = quietly(gate.report, "T", [])
        self.assertTrue(ok)
        self.assertIn("  ok", out)
        bad, out = quietly(gate.report, "T", ["x"])
        self.assertFalse(bad)
        self.assertIn("  FAIL  x", out)


class TheWholeRun(unittest.TestCase):
    """`main` wired to the boundaries: the renderer, the kustomize builds, the
    ApplicationSets and the Go program."""

    DEPLOYMENT = "kind: Deployment\napiVersion: apps/v1\nmetadata: {name: d}\n"

    def run_main(self, renders, render_answer, evaluate_answer, floating=None, floor=1):
        calls = []
        # The runtime pods that carry a manifest: the privileged ones name
        # namespaces these fleets do not label.
        shown = tuple(p for p in gate.RUNTIME_PODS if p.manifest)

        def call(binary, command, request):
            calls.append((command, request))
            return {"kinds": KINDS_ANSWER, "render": render_answer}.get(command, evaluate_answer)

        with (
            mock.patch.object(gate.gatelib, "require"),
            mock.patch.object(gate.admission, "render_units", return_value=renders),
            mock.patch.object(gate, "MIN_RENDERED", floor),
            mock.patch.object(gate, "RUNTIME_PODS", shown),
            mock.patch.object(gate, "kustomize_roots", return_value=[]),
            mock.patch.object(gate, "render_requests", return_value=([{"id": "0"}], ["app"], [])),
            mock.patch.object(gate, "build_program", return_value=pathlib.Path("/bin/true")),
            mock.patch.object(gate, "call", call),
            mock.patch.object(gate, "FLOATING_VERSION", floating or {}),
        ):
            code, out = quietly(gate.main)
        return code, out, calls

    @staticmethod
    def request(calls, command):
        return next(r for c, r in calls if c == command)

    def render(self, namespace="monitoring", text=None):
        return mock.Mock(
            what="x@1 (staging)", owner="x@1", namespace=namespace, text=text or self.DEPLOYMENT
        )

    def labelled(self, namespace="monitoring", lab=None):
        return {
            "items": [
                {
                    "id": "0",
                    "spec": {
                        "destination": {"namespace": namespace},
                        "syncPolicy": {
                            "syncOptions": ["CreateNamespace=true"],
                            "managedNamespaceMetadata": {"labels": lab or labels()},
                        },
                    },
                }
            ]
        }

    def test_a_clean_fleet_passes(self):
        code, out, calls = self.run_main(
            [self.render()],
            self.labelled(),
            {
                "library": "v0.36.7",
                "results": [{"id": "0", "allowed": True}, {"id": "1", "allowed": True}],
            },
        )
        self.assertEqual(code, 0, out)
        self.assertIn("Pod Security gate PASSED over 1 namespaces and 2 pod templates.", out)
        self.assertIn("monitoring               enforces baseline:v1.36", out)
        subjects = self.request(calls, "evaluate")["subjects"]
        self.assertEqual(subjects[0]["object"]["metadata"]["namespace"], "monitoring")
        runtime = subjects[1]
        self.assertEqual(
            (runtime["level"], runtime["version"], runtime["object"]["kind"]),
            ("restricted", V, "Pod"),
            "the Argo step pod is judged at restricted, at the version the catalog pins",
        )

    def test_a_runtime_pod_in_a_labelled_namespace_is_judged_at_its_version(self):
        floating = {"eval-runner": "why"}
        unpinned = labels("restricted", enforce_version=None, warn_version=None, audit_version=None)
        render_answer = self.labelled("eval-runner", unpinned)
        code, out, calls = self.run_main(
            [self.render("eval-runner")],
            render_answer,
            {
                "library": "v0.36.7",
                "results": [{"id": "0", "allowed": True}, {"id": "1", "allowed": True}],
            },
            floating=floating,
        )
        self.assertEqual(self.request(calls, "evaluate")["subjects"][1]["version"], gate.LATEST)
        # eval-runner is not shipped as a manifest here, so the stale-entry check
        # passes only because an Application labels it.
        self.assertEqual(code, 0, out)

    def test_the_program_names_the_kinds_before_anything_is_judged(self):
        code, out, calls = self.run_main(
            [self.render()],
            self.labelled(),
            {
                "library": "v0.37.3",
                "results": [{"id": "0", "allowed": True}, {"id": "1", "allowed": True}],
            },
        )
        self.assertEqual(code, 0, out)
        self.assertEqual([c for c, _ in calls], ["kinds", "render", "evaluate"])
        self.assertIn(", ".join(sorted(KINDS)), out)

    def test_a_pod_template_is_judged_in_the_namespace_it_lands_in(self):
        template = self.render(
            text="kind: PodTemplate\napiVersion: v1\nmetadata: {name: t}\ntemplate: {}\n"
        )
        code, out, calls = self.run_main(
            [self.render(), template],
            self.labelled(),
            {
                "library": "v0.37.3",
                "results": [{"id": str(i), "allowed": True} for i in range(3)],
            },
        )
        self.assertEqual(code, 0, out)
        subjects = self.request(calls, "evaluate")["subjects"]
        self.assertEqual(subjects[1]["object"]["kind"], "PodTemplate")
        self.assertEqual(subjects[1]["object"]["metadata"]["namespace"], "monitoring")

    def test_a_refused_pod_fails_the_gate(self):
        code, out, _ = self.run_main(
            [self.render()],
            self.labelled(),
            {
                "library": "v0.36.7",
                "results": [
                    {"id": "0", "allowed": False, "forbidden": "privileged"},
                    {"id": "1", "allowed": True},
                ],
            },
        )
        self.assertEqual(code, 1)
        self.assertIn("refused: privileged", out)
        self.assertIn("Pod Security gate FAILED.", out)

    def test_no_render_cannot_run(self):
        code, _, calls = self.run_main(None, {}, {})
        self.assertEqual((code, calls), (gate.gatelib.CANNOT_RUN, []))

    def test_a_fleet_below_the_floor_cannot_run(self):
        code, out, calls = self.run_main([self.render()], {}, {}, floor=2)
        self.assertEqual((code, calls), (gate.gatelib.CANNOT_RUN, []))
        self.assertIn("below the floor of", out)

    def test_with_nothing_labelled_runtime_pods_are_judged_at_latest(self):
        code, out, calls = self.run_main(
            [self.render()],
            {"items": []},
            {"library": "v0.36.7", "results": [{"id": "0", "allowed": True}]},
        )
        self.assertEqual(code, 1, "monitoring lands a workload and nothing labels it")
        self.assertEqual(self.request(calls, "evaluate")["subjects"][0]["version"], gate.LATEST)


if __name__ == "__main__":
    unittest.main()
