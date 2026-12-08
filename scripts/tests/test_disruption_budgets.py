"""Unit tests for the disruption-budget gate.

A budget that allows no eviction stalls every drain of the node its pod runs
on; one that covers no pod protects nothing; and the eviction API refuses a pod
two budgets cover. Each verdict is held here to the arithmetic the disruption
controller runs, against renders built in the test.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from typing import Any
from unittest import mock

from gateloader import load

db = load("check-disruption-budgets")


def placed(
    kind: str,
    name: str,
    spec: Any = None,
    namespace: str = "ns",
    source: str = "s",
    cluster: dict[str, str] | None = None,
):
    doc: dict[str, Any] = {"kind": kind, "metadata": {"name": name}}
    if spec is not None:
        doc["spec"] = spec
    return db.Placed(source, namespace, doc, cluster or {})


def deployment(name: str, labels: dict[str, str], replicas: Any = 2, **kw):
    spec: dict[str, Any] = {"template": {"metadata": {"labels": labels}}}
    if replicas is not None:
        spec["replicas"] = replicas
    return placed("Deployment", name, spec, **kw)


def budget(name: str, selector: Any, cluster: dict[str, str] | None = None, **keys: Any):
    spec: dict[str, Any] = dict(keys)
    if selector is not None:
        spec["selector"] = selector
    return placed("PodDisruptionBudget", name, spec, cluster=cluster)


def rendering(
    source: str,
    env: str,
    manifest: str,
    ok: bool = True,
    message: str = "rendered",
    labels: dict[str, str] | None = None,
    refused: str = "",
):
    return db.rd.Rendering(
        source, env, f"x {source}", lambda: (ok, message, manifest), "dest", labels or {}, refused
    )


# The two observability tiers' ApplicationSets select their clusters by one
# label with two values, so no cluster holds both.
FULL = {"argocd.argoproj.io/secret-type": "cluster", "observability/tier": "full"}
FLOOR = {"argocd.argoproj.io/secret-type": "cluster", "observability/tier": "floor"}


def quiet(fn, *args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = fn(*args)
    return result, out.getvalue(), err.getvalue()


class Selectors(unittest.TestCase):
    """policy/v1 selector matching, as LabelSelectorAsSelector builds it."""

    LABELS = {"app": "a", "tier": "web"}

    def test_absent_and_empty(self):
        self.assertFalse(db.selects(None, self.LABELS))
        self.assertFalse(db.selects("app=a", self.LABELS))
        self.assertTrue(db.selects({}, self.LABELS))

    def test_match_labels(self):
        self.assertTrue(db.selects({"matchLabels": {"app": "a"}}, self.LABELS))
        self.assertFalse(db.selects({"matchLabels": {"app": "b"}}, self.LABELS))
        self.assertFalse(db.selects({"matchLabels": {"zone": "a"}}, self.LABELS))

    def test_every_operator(self):
        def expr(op: str, key: str = "tier", values: Any = None) -> dict:
            req: dict[str, Any] = {"key": key, "operator": op}
            if values is not None:
                req["values"] = values
            return {"matchExpressions": [req]}

        cases = [
            (expr("In", values=["web", "api"]), True),
            (expr("In", values=["api"]), False),
            (expr("In", key="zone", values=["web"]), False),
            (expr("NotIn", values=["web"]), False),
            (expr("NotIn", values=["api"]), True),
            (expr("NotIn", key="zone", values=["web"]), True),
            (expr("Exists"), True),
            (expr("Exists", key="zone"), False),
            (expr("DoesNotExist"), False),
            (expr("DoesNotExist", key="zone"), True),
            (expr("Gt", values=["1"]), False),
        ]
        for selector, want in cases:
            with self.subTest(selector=selector):
                self.assertEqual(db.selects(selector, self.LABELS), want)

    def test_labels_and_expressions_together(self):
        both = {
            "matchLabels": {"app": "a"},
            "matchExpressions": [{"key": "tier", "operator": "Exists"}],
        }
        self.assertTrue(db.selects(both, self.LABELS))
        self.assertFalse(db.selects(both, {"app": "a"}))


class FewestPods(unittest.TestCase):
    def test_replicas_as_written(self):
        self.assertEqual(db.fewest_pods(deployment("d", {}, replicas=3), []), 3)
        self.assertEqual(db.fewest_pods(deployment("d", {}, replicas=None), []), 1)
        self.assertEqual(db.fewest_pods(deployment("d", {}, replicas=0), []), 0)
        self.assertEqual(db.fewest_pods(placed("Deployment", "d"), []), 1)

    def test_a_scaler_sets_the_floor(self):
        d = deployment("d", {}, replicas=5)

        def hpa(spec: dict, kind: str = "HorizontalPodAutoscaler", namespace: str = "ns"):
            return placed(kind, "h", spec, namespace=namespace)

        target = {"kind": "Deployment", "name": "d"}
        cases = [
            (hpa({"scaleTargetRef": target, "minReplicas": 3}), 3),
            (hpa({"scaleTargetRef": target}), 1),
            (hpa({"scaleTargetRef": {"name": "d"}, "minReplicaCount": 2}, "ScaledObject"), 2),
            (hpa({"scaleTargetRef": {"name": "d"}, "minReplicaCount": 0}, "ScaledObject"), 1),
            (hpa({"scaleTargetRef": {"name": "d"}}, "ScaledObject"), 1),
            # Not this workload's: another namespace, name or kind leaves spec.replicas.
            (hpa({"scaleTargetRef": target, "minReplicas": 3}, namespace="other"), 5),
            (hpa({"scaleTargetRef": {"kind": "Deployment", "name": "e"}, "minReplicas": 3}), 5),
            (hpa({"scaleTargetRef": {"kind": "StatefulSet", "name": "d"}, "minReplicas": 3}), 5),
        ]
        for scaler, want in cases:
            with self.subTest(scaler=scaler.doc):
                self.assertEqual(db.fewest_pods(d, [scaler]), want)


class Scaled(unittest.TestCase):
    """intstr.GetScaledValueFromIntOrPercent with roundUp, and what the API refuses."""

    def test_counts_and_percentages(self):
        self.assertEqual(db.scaled(2, 5), 2)
        self.assertEqual(db.scaled(0, 5), 0)
        self.assertEqual(db.scaled("50%", 3), 2)
        self.assertEqual(db.scaled("50%", 1), 1)
        self.assertEqual(db.scaled("10%", 1), 1)
        self.assertEqual(db.scaled("0%", 4), 0)
        self.assertEqual(db.scaled("100%", 4), 4)

    def test_what_the_api_server_refuses(self):
        for value in (True, -1, "101%", "1", "half", None):
            with self.subTest(value=value):
                self.assertIsNone(db.scaled(value, 4))


class BudgetProblems(unittest.TestCase):
    D1 = deployment("d", {"app": "a"}, replicas=1)

    def verdict(self, pods: int, **keys: Any) -> list[str]:
        return db.budget_problems(budget("b", {}, **keys), [self.D1], pods)

    def test_a_budget_that_covers_nothing(self):
        (problem,) = db.budget_problems(budget("b", {}, maxUnavailable=1), [], 0)
        self.assertIn("covers no pod", problem)

    def test_budgets_that_allow_no_eviction(self):
        for pods, keys in (
            (1, {"minAvailable": 1}),
            (2, {"minAvailable": 2}),
            (1, {"minAvailable": "50%"}),
            (3, {"maxUnavailable": 0}),
            (3, {"maxUnavailable": "0%"}),
        ):
            with self.subTest(pods=pods, keys=keys):
                (problem,) = self.verdict(pods, **keys)
                self.assertIn("allows no disruption", problem)
                self.assertIn(f"run {pods} pod(s)", problem)
                self.assertIn("Deployment d", problem)

    def test_budgets_that_allow_one(self):
        for pods, keys in (
            (1, {"maxUnavailable": 1}),
            (2, {"minAvailable": 1}),
            (2, {"minAvailable": "50%"}),
            (2, {"maxUnavailable": 5}),
            (1, {"maxUnavailable": "10%"}),
        ):
            with self.subTest(pods=pods, keys=keys):
                self.assertEqual(self.verdict(pods, **keys), [])

    def test_workloads_scaled_to_nothing(self):
        self.assertEqual(self.verdict(0, minAvailable=1), [])

    def test_budgets_the_api_server_refuses_or_that_protect_nothing(self):
        cases: list[tuple[dict[str, Any], str]] = [
            ({"minAvailable": 1, "maxUnavailable": 1}, "sets both"),
            ({"maxUnavailable": "most"}, "maxUnavailable 'most', which is neither"),
            ({"minAvailable": -1}, "minAvailable -1, which is neither"),
            ({}, "sets neither"),
        ]
        for keys, said in cases:
            with self.subTest(keys=keys):
                (problem,) = self.verdict(2, **keys)
                self.assertIn(said, problem)


class Placement(unittest.TestCase):
    def test_what_a_placed_object_reads(self):
        p = db.Placed(
            "addons/x", "ns", {"kind": "Deployment", "metadata": {"name": "d"}, "spec": []}
        )
        self.assertEqual((p.kind, p.name, p.spec), ("Deployment", "d", {}))
        self.assertEqual(str(p), "Deployment ns/d (addons/x)")
        unplaced = db.Placed("catalog/c", "", {"kind": "StatefulSet", "metadata": {"name": "s"}})
        self.assertEqual(str(unplaced), "StatefulSet the destination of catalog/c/s (catalog/c)")

    def test_side_by_side(self):
        a = placed("Deployment", "a", namespace="ns", source="one")
        self.assertTrue(a.beside(placed("Deployment", "b", namespace="ns", source="two")))
        self.assertFalse(a.beside(placed("Deployment", "b", namespace="other", source="one")))
        self.assertFalse(a.beside(placed("Deployment", "b", namespace="", source="one")))
        loose = placed("Deployment", "a", namespace="", source="one")
        self.assertTrue(loose.beside(placed("Deployment", "b", namespace="", source="one")))
        self.assertFalse(loose.beside(placed("Deployment", "b", namespace="", source="two")))

    def test_sources_that_never_share_a_cluster_are_not_side_by_side(self):
        full = placed("Deployment", "a", namespace="ns", source="one", cluster=FULL)
        floor = placed("Deployment", "b", namespace="ns", source="two", cluster=FLOOR)
        self.assertFalse(full.beside(floor))
        self.assertFalse(floor.beside(full))
        # A label one selector does not name narrows nothing, and a source
        # whose labels are not read can land beside anything.
        self.assertTrue(full.beside(placed("Deployment", "c", source="three", cluster={"x": "y"})))
        self.assertTrue(full.beside(placed("Deployment", "d", source="kustomize")))


class Collecting(unittest.TestCase):
    MANIFEST = """
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata: {name: b, namespace: ns}
spec: {maxUnavailable: 1, selector: {matchLabels: {app: a}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: d}
spec: {replicas: 2, template: {metadata: {labels: {app: a}}}}
---
apiVersion: autoscaling/v2
kind: HorizontalPodAutoscaler
metadata: {name: h, namespace: ns}
spec: {scaleTargetRef: {kind: Deployment, name: d}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: c}
data: {flag: =}
---
- not an object
"""

    def test_a_render_sorted_into_its_cluster(self):
        cluster = db.Cluster()
        cluster.add(rendering("addons/a", "development", "", labels=FULL), self.MANIFEST)
        self.assertEqual([b.name for b in cluster.budgets], ["b"])
        self.assertEqual(
            {
                dict(p.cluster_labels)["observability/tier"]
                for p in cluster.budgets + cluster.workloads
            },
            {"full"},
        )
        self.assertEqual([(w.name, w.namespace) for w in cluster.workloads], [("d", "dest")])
        self.assertEqual([s.name for s in cluster.scalers], ["h"])

    def test_every_environment_and_what_did_not_render(self):
        clusters, failures = db.collect(
            [
                rendering("addons/a", "development", self.MANIFEST),
                rendering("addons/a", "hub", "", message="no hub values"),
                rendering("addons/b", "staging", "", ok=False, message="bad values"),
                rendering("shared", db.rd.EVERY_ENVIRONMENT, self.MANIFEST),
            ]
        )
        self.assertEqual(failures, ["x addons/b (staging) did not render: bad values"])
        self.assertEqual(sorted(clusters), ["development"])
        self.assertEqual(len(clusters["development"].budgets), 2)


class ClusterProblems(unittest.TestCase):
    def test_a_pod_two_budgets_cover(self):
        cluster = db.Cluster(
            budgets=[
                budget("one", {"matchLabels": {"app": "a"}}, maxUnavailable=1),
                budget("two", {"matchLabels": {"tier": "web"}}, maxUnavailable=1),
            ],
            workloads=[deployment("d", {"app": "a", "tier": "web"})],
        )
        (problem,) = db.cluster_problems("production", cluster)
        self.assertIn("production: Deployment ns/d (s) is covered by 2 budgets (one, two)", problem)
        self.assertIn("the eviction API refuses", problem)

    def test_two_tiers_that_never_share_a_cluster(self):
        # Both observability tiers render monitoring/otel-gateway and a budget
        # over it with one selector. Each pod is covered once, on its own tier.
        selector = {"matchLabels": {"app.kubernetes.io/instance": "otel-gateway"}}
        labels = {"app.kubernetes.io/instance": "otel-gateway"}
        cluster = db.Cluster(
            budgets=[
                budget("otel-gateway", selector, cluster=FULL, maxUnavailable=1),
                budget("otel-gateway", selector, cluster=FLOOR, maxUnavailable=1),
            ],
            workloads=[
                deployment("otel-gateway", labels, namespace="ns", source="full", cluster=FULL),
                deployment("otel-gateway", labels, namespace="ns", source="floor", cluster=FLOOR),
            ],
        )
        self.assertEqual(db.cluster_problems("production", cluster), [])

    def test_two_budgets_on_one_tier_still_collide(self):
        selector = {"matchLabels": {"app.kubernetes.io/instance": "otel-gateway"}}
        cluster = db.Cluster(
            budgets=[
                budget("one", selector, cluster=FULL, maxUnavailable=1),
                budget("two", selector, cluster=FULL, maxUnavailable=1),
            ],
            workloads=[
                deployment(
                    "otel-gateway",
                    {"app.kubernetes.io/instance": "otel-gateway"},
                    cluster=FULL,
                )
            ],
        )
        (problem,) = db.cluster_problems("production", cluster)
        self.assertIn("is covered by 2 budgets (one, two)", problem)

    def test_budgets_match_workloads_in_their_own_namespace(self):
        elsewhere = deployment("d", {"app": "a"}, replicas=1, namespace="other")
        here = deployment("e", {"app": "a"}, replicas=2)
        cluster = db.Cluster(
            budgets=[budget("b", {"matchLabels": {"app": "a"}}, minAvailable=1)],
            workloads=[elsewhere, here],
        )
        self.assertEqual(db.cluster_problems("staging", cluster), [])
        cluster.workloads = [elsewhere]
        (problem,) = db.cluster_problems("staging", cluster)
        self.assertIn("staging: PodDisruptionBudget ns/b (s) covers no pod", problem)

    def test_a_scaler_floor_counts(self):
        cluster = db.Cluster(
            budgets=[budget("b", {"matchLabels": {"app": "a"}}, minAvailable=1)],
            workloads=[deployment("d", {"app": "a"}, replicas=3)],
            scalers=[
                placed(
                    "HorizontalPodAutoscaler",
                    "h",
                    {"scaleTargetRef": {"kind": "Deployment", "name": "d"}, "minReplicas": 1},
                )
            ],
        )
        (problem,) = db.cluster_problems("development", cluster)
        self.assertIn("Deployment d run 1 pod(s) at the fewest, and it requires 1 healthy", problem)


class Check(unittest.TestCase):
    GOOD = """
kind: PodDisruptionBudget
metadata: {name: b, namespace: ns}
spec: {maxUnavailable: 1, selector: {matchLabels: {app: a}}}
---
kind: Deployment
metadata: {name: d, namespace: ns}
spec: {replicas: 1, template: {metadata: {labels: {app: a}}}}
"""

    def run_check(self, *renderings):
        return quiet(db.check, lambda: list(renderings))

    def test_a_render_that_fails(self):
        code, out, _ = self.run_check(rendering("a", "development", "", ok=False, message="boom"))
        self.assertEqual(code, db.gatelib.CANNOT_RUN)
        self.assertIn("did not render", out)

    def test_renders_holding_no_budget(self):
        code, out, _ = self.run_check(rendering("a", "development", "kind: ConfigMap\n"))
        self.assertEqual(code, db.gatelib.CANNOT_RUN)
        self.assertIn("held no PodDisruptionBudget", out)

    def test_a_placement_no_one_selector_states_cannot_run(self):
        """Matching reads placement, so a source placed nowhere certain stops the gate."""
        split = "a is deployed through generators that select different clusters"
        code, out, _ = self.run_check(rendering("a", "development", self.GOOD, refused=split))
        self.assertEqual(code, db.gatelib.CANNOT_RUN)
        self.assertIn(f"Cannot run: {split}", out)

    def test_a_budget_that_blocks_drains(self):
        blocking = self.GOOD.replace("maxUnavailable: 1", "minAvailable: 1")
        code, out, err = self.run_check(rendering("a", "development", blocking))
        self.assertEqual(code, 1)
        self.assertIn("development: 1 budget(s) over 1 workload(s)", out)
        self.assertIn("1 disruption budget problem(s)", err)
        self.assertIn("allows no disruption", err)

    def test_a_clean_fleet(self):
        code, out, err = self.run_check(rendering("a", "development", self.GOOD))
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Every one of the 1 covers a pod", out)

    def test_main_checks_every_rendering(self):
        with mock.patch.object(db, "check", return_value=0) as check:
            self.assertEqual(db.main([]), 0)
        check.assert_called_once_with(db.rd.renderings)


if __name__ == "__main__":
    unittest.main()
