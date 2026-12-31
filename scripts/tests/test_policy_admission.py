"""Unit tests for the policy-admission gate's verdict.

This gate answers the question the fleet cannot answer anywhere else: would any
addon be DENIED at admission on a cluster running the Deny-tier policies? It
reaches a chart registry, so the positive-control sweep exempts it — which left
the whole verdict resting on nobody having read it.

The verdict is where it matters. Every branch below is one where a wrong answer
prints the sentence a healthy fleet prints: a canary the run never evaluated, a
runtime pod nothing matched, a namespace receiving workloads that no exclusion
list covers. Each of those produces an empty result set, and an empty result set
is what "no addon was denied" looks like from the outside.

Everything here is offline. helm, kustomize and kyverno are replaced by a stub
that answers the way each one does, so the render walk, the policy build and the
run that ties them together are exercised against the outputs those tools give,
and the report kyverno produces is supplied directly, in the shapes it emits.
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import yaml
from gateloader import load

gate = load("check-policy-admission")


def quietly(fn, *args, **kwargs):
    """Run a gate function that narrates to stdout, returning its verdict."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        result = fn(*args, **kwargs)
    return result, buf.getvalue()


def result(
    policy="require-readiness-probe",
    index="0",
    verdict="fail",
    namespace="workloads",
    name="app",
    kind="Deployment",
):
    """One ValidatingPolicy entry as kyverno writes it into a policy report.

    The rule is always `validation`; which validation is in the properties.
    """
    return {
        "source": "KyvernoValidatingPolicy",
        "policy": policy,
        "rule": "validation",
        "result": verdict,
        "resources": [{"kind": kind, "namespace": namespace, "name": name}],
        "properties": {"cel.validationIndex": index},
    }


def canary(policy="require-readiness-probe", verdict="fail"):
    return result(
        policy=policy, verdict=verdict, namespace=gate.CANARY_NAMESPACE, name=gate.CANARY_NAME
    )


def runtime_pod(verdict="pass", policy="require-run-as-non-root"):
    return result(
        policy=policy,
        verdict=verdict,
        kind="Pod",
        namespace=gate.RUNTIME_POD_NAMESPACE,
        name=gate.RUNTIME_POD_NAME,
    )


def replica_set(verdict="fail", policy="require-cpu-limit"):
    return result(
        policy=policy,
        verdict=verdict,
        kind="ReplicaSet",
        namespace=gate.CANARY_NAMESPACE,
        name=gate.REPLICASET_NAME,
    )


# A check and its existing-violation term in the form the gate derives.
COMPLIANT = (
    "object.spec.template.spec.containers.all(c,\n  c.?livenessProbe.?periodSeconds.orValue(0) > 0)"
)
EXISTING = (
    "oldObject != null && has(oldObject.kind) &&\n"
    "!(oldObject.spec.template.spec.containers.all(c,\n"
    "  c.?livenessProbe.?periodSeconds.orValue(0) > 0))"
)


def validating_policy(name, namespaces=("monitoring", "kyverno"), validations=1, **narrowing):
    """A ValidatingPolicy shaped like the exclusion-bearing ones.

    `narrowing` adds spec fields (or, for objectSelector / excludeResourceRules /
    extra_expressions / matchLabels, matchConstraints fields) that narrow what
    the policy matches beyond the shared namespace exclusion.
    """
    exprs = [
        {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": list(namespaces)}
    ]
    exprs += narrowing.pop("extra_expressions", [])
    selector: dict = {"matchExpressions": exprs}
    if "matchLabels" in narrowing:
        selector["matchLabels"] = narrowing.pop("matchLabels")
    mc: dict = {
        "namespaceSelector": selector,
        "resourceRules": [
            {
                "apiGroups": ["apps"],
                "apiVersions": ["v1"],
                "operations": ["CREATE", "UPDATE"],
                "resources": ["deployments"],
            }
        ],
    }
    for field in ("objectSelector", "excludeResourceRules"):
        if field in narrowing:
            mc[field] = narrowing.pop(field)
    spec = {
        "validationActions": ["Audit"],
        "failurePolicy": "Fail",
        "evaluation": {"admission": {"enabled": True}, "background": {"enabled": True}},
        "matchConstraints": mc,
        "variables": [
            {"name": "compliant", "expression": COMPLIANT},
            {"name": "existingViolation", "expression": EXISTING},
        ],
        "validations": [{"expression": gate.GRANDFATHERED, "message": "m"}] * validations,
    }
    spec.update(narrowing)
    return {
        "apiVersion": "policies.kyverno.io/v1",
        "kind": "ValidatingPolicy",
        "metadata": {"name": name},
        "spec": spec,
    }


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(["kyverno"], returncode, stdout, stderr)


class NormalisingARender(unittest.TestCase):
    """`_prepare` decides which manifests reach kyverno and in which namespace.

    Both halves change the verdict silently. A workload left unqualified misses
    the namespace exclusion and is reported as a denial that would not happen; a
    manifest dropped here is one the run cannot deny at all.
    """

    def prepare(self, docs, namespace="monitoring"):
        landed: set[str] = set()
        rendered = "\n---\n".join(yaml.safe_dump(d, sort_keys=False) for d in docs)
        out = list(yaml.safe_load_all(gate._prepare(rendered, namespace, landed)))
        return [d for d in out if d], landed

    def test_a_workload_without_a_namespace_is_qualified_with_the_release_one(self):
        docs, landed = self.prepare(
            [{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "loki"}}]
        )
        self.assertEqual(docs[0]["metadata"]["namespace"], "monitoring")
        self.assertEqual(landed, {"monitoring"})

    def test_a_namespace_the_chart_sets_is_left_alone_and_is_what_lands(self):
        """The coverage claim is about where pods END UP, not where helm aimed."""
        docs, landed = self.prepare(
            [
                {
                    "apiVersion": "apps/v1",
                    "kind": "DaemonSet",
                    "metadata": {"name": "agent", "namespace": "kube-system"},
                }
            ]
        )
        self.assertEqual(docs[0]["metadata"]["namespace"], "kube-system")
        self.assertEqual(
            landed,
            {"kube-system"},
            "a chart placing a workload outside the release namespace "
            "must be recorded where it lands, or the exclusion "
            "coverage check compares against the wrong namespace",
        )

    def test_a_non_workload_kind_is_neither_qualified_nor_recorded(self):
        docs, landed = self.prepare(
            [{"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "cfg"}}]
        )
        self.assertNotIn("namespace", docs[0]["metadata"])
        self.assertEqual(landed, set())

    def test_a_helm_test_hook_is_dropped(self):
        """ArgoCD skips test hooks, so a chart's test Pod never hits admission."""
        docs, landed = self.prepare(
            [
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": "probe", "annotations": {"helm.sh/hook": "test"}},
                },
                {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "real"}},
            ]
        )
        self.assertEqual([d["metadata"]["name"] for d in docs], ["real"])
        self.assertEqual(landed, {"monitoring"})

    def test_a_kindless_document_is_dropped(self):
        """A kind-less mapping is not a Kubernetes object.

        Written back, kyverno rejects the whole resource file with "Object
        'Kind' is missing" and the run evaluates nothing — which reports as no
        addon being denied.
        """
        docs, _ = self.prepare(
            [
                {"Pulled": "ghcr.io/x/y:1.0"},
                {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "real"}},
            ]
        )
        self.assertEqual([d["metadata"]["name"] for d in docs], ["real"])

    def test_every_workload_kind_is_qualified(self):
        for kind in sorted(gate.WORKLOAD_KINDS):
            with self.subTest(kind=kind):
                docs, landed = self.prepare(
                    [{"apiVersion": "v1", "kind": kind, "metadata": {"name": "w"}}]
                )
                self.assertEqual(docs[0]["metadata"]["namespace"], "monitoring")
                self.assertEqual(landed, {"monitoring"})


class ValidationKeysFromAReport(unittest.TestCase):
    """A ValidatingPolicy result names no rule; its validation index does.

    The canary is checked against `policy/<index>` keys read off the policy
    YAML, so the key has to come from the property, not from the `rule` field,
    which reads `validation` for every policy and every validation.
    """

    def test_the_key_is_the_policy_and_its_validation_index(self):
        self.assertEqual(
            gate._rule_key(result(policy="require-labels", index="0")), "require-labels/0"
        )

    def test_a_second_validation_keys_apart_from_the_first(self):
        self.assertEqual(gate._rule_key(result(policy="p", index="1")), "p/1")

    def test_a_result_with_no_index_matches_no_validation(self):
        """A key no policy can produce, so it never counts as exercised."""
        bare = {"policy": "require-labels", "rule": "validation", "result": "fail"}
        self.assertEqual(gate._rule_key(bare), "require-labels/?")


class IdentifyingTheProbes(unittest.TestCase):
    """Namespace AND name. Either alone matches an addon that happens to share it."""

    def test_the_canary_is_matched_on_both_coordinates(self):
        self.assertTrue(gate._is_canary(canary()))
        self.assertFalse(gate._is_canary(result(namespace="workloads", name=gate.CANARY_NAME)))
        self.assertFalse(
            gate._is_canary(result(namespace=gate.CANARY_NAMESPACE, name="something-else"))
        )

    def test_the_runtime_pod_is_matched_on_both_coordinates(self):
        self.assertTrue(gate._is_runtime_pod(runtime_pod()))
        self.assertFalse(
            gate._is_runtime_pod(result(namespace="workloads", name=gate.RUNTIME_POD_NAME))
        )

    def test_a_result_carrying_no_resources_matches_neither(self):
        bare = {"policy": "p", "rule": "r", "result": "fail"}
        self.assertFalse(gate._is_canary(bare))
        self.assertFalse(gate._is_runtime_pod(bare))


class TheRuntimePodVerdictIsTwoSided(unittest.TestCase):
    """An Argo workflow step pod carries no probes and cannot.

    "No rule denied it" and "no rule ever saw it" are the same empty result set,
    and the second is the failure being guarded against.
    """

    def test_a_pod_no_rule_evaluated_is_not_admitted(self):
        verdict, out = quietly(gate.judge_runtime_pod, [result(verdict="pass")])
        self.assertFalse(verdict)
        self.assertIn("evaluated by NO rule", out)

    def test_a_pod_at_least_one_rule_passed_and_none_denied_is_admitted(self):
        verdict, _ = quietly(
            gate.judge_runtime_pod, [runtime_pod("pass"), runtime_pod("pass", "require-labels")]
        )
        self.assertTrue(verdict)

    def test_a_denial_alongside_a_pass_still_fails(self):
        for denial in ("fail", "warn", "error"):
            with self.subTest(denial=denial):
                verdict, out = quietly(
                    gate.judge_runtime_pod,
                    [runtime_pod("pass"), runtime_pod(denial, "require-non-root")],
                )
                self.assertFalse(verdict)
                self.assertIn("denied by 1 rule", out)

    def test_a_skip_is_neither_a_pass_nor_a_denial(self):
        """A skipped rule proves nothing was evaluated, so the pass is missing."""
        verdict, out = quietly(gate.judge_runtime_pod, [runtime_pod("skip")])
        self.assertFalse(verdict)
        self.assertIn("evaluated by NO rule", out)


class TheReplicaSetIsRefusedByNothing(unittest.TestCase):
    """A Deployment that predates Deny rolls out through a ReplicaSet created anew,
    which no allowance for an update covers."""

    def test_each_refusal_fails_and_names_its_validation(self):
        for verdict in ("fail", "warn", "error"):
            with self.subTest(verdict=verdict):
                ok, out = quietly(gate.judge_replica_set, [replica_set(verdict)])
                self.assertFalse(ok)
                self.assertIn("refused by 1 validation(s)", out)
                self.assertIn(f"[{verdict}] require-cpu-limit/0", out)

    def test_a_replica_set_no_validation_matched_passes(self):
        """Nothing has to pass here: the canary, in the same run and with the same
        template, is what shows the validations were evaluated."""
        for results in ([], [canary()], [replica_set("skip")], [replica_set("pass")]):
            with self.subTest(results=results):
                self.assertTrue(quietly(gate.judge_replica_set, results)[0])

    def test_it_differs_from_the_canary_in_kind_and_name_alone(self):
        canary, copy = (yaml.safe_load(m) for m in (gate.CANARY_MANIFEST, gate.REPLICASET_MANIFEST))
        self.assertEqual((canary["kind"], copy["kind"]), ("Deployment", "ReplicaSet"))
        renamed = gate.REPLICASET_MANIFEST.replace(gate.REPLICASET_NAME, gate.CANARY_NAME)
        self.assertEqual({**yaml.safe_load(renamed), "kind": "Deployment"}, canary)


class TheRunVerdict(unittest.TestCase):
    """`judge` fails on both sides: what was denied, and what was never evaluated."""

    RULES = {"require-readiness-probe/0", "require-labels/0"}

    def clean_report(self, canary_result="fail"):
        return {
            "summary": {"pass": 1, "fail": 2},
            "results": [
                canary("require-readiness-probe", canary_result),
                canary("require-labels", canary_result),
                runtime_pod("pass"),
            ],
        }

    def judge(self, report, proc=None, canary_result="fail"):
        return quietly(gate.judge, "test", report, proc or completed(), self.RULES, canary_result)

    def test_a_run_that_exercised_every_rule_and_flagged_nothing_passes(self):
        verdict, out = self.judge(self.clean_report())
        self.assertTrue(verdict)
        self.assertIn("canary failed by all 2 validations", out)
        self.assertIn("no addon flagged", out)

    def test_an_empty_report_at_exit_zero_is_named_as_matching_nothing(self):
        """Kyverno emits nothing and exits 0 when its rules matched no resource.

        That is indistinguishable from success to an exit-code check, which is
        why the verdict is read out of the report instead.
        """
        verdict, out = self.judge(None, completed(returncode=0, stdout=""))
        self.assertFalse(verdict)
        self.assertIn("matched NO resource", out)

    def test_an_unparseable_report_reports_the_child_failure(self):
        verdict, out = self.judge(None, completed(returncode=2, stderr="panic: boom"))
        self.assertFalse(verdict)
        self.assertIn("panic: boom", out)

    def test_a_rule_that_never_reported_the_canary_fails_the_run(self):
        report = self.clean_report()
        report["results"] = [r for r in report["results"] if r["policy"] != "require-labels"]
        verdict, out = self.judge(report)
        self.assertFalse(verdict)
        self.assertIn("require-labels", out)
        self.assertIn("did not evaluate", out)

    def test_a_canary_reported_at_the_wrong_result_does_not_count_as_exercised(self):
        """A run that only warns has not refused anything."""
        verdict, out = self.judge(self.clean_report(canary_result="warn"), canary_result="fail")
        self.assertFalse(verdict)
        self.assertIn("did not evaluate", out)

    def test_a_flagged_addon_fails_the_run(self):
        report = self.clean_report()
        report["results"].append(result(namespace="monitoring", name="loki", verdict="fail"))
        verdict, out = self.judge(report)
        self.assertFalse(verdict)
        self.assertIn("monitoring/loki", out)

    def test_the_runtime_pod_is_not_counted_among_flagged_addons(self):
        """Its verdict is judged separately and names what actually broke."""
        report = self.clean_report()
        report["results"].append(runtime_pod("fail", "require-cpu-limit"))
        verdict, out = self.judge(report)
        self.assertFalse(verdict)
        self.assertIn("no addon flagged", out)
        self.assertIn("runtime pod was denied", out)

    def test_a_refused_replica_set_fails_the_run_and_is_no_addon(self):
        report = self.clean_report()
        report["results"].append(replica_set())
        verdict, out = self.judge(report)
        self.assertFalse(verdict)
        self.assertIn("no addon flagged", out)
        self.assertIn("a ReplicaSet was refused", out)

    def test_a_long_list_of_flagged_addons_is_cut_at_twenty_and_counted(self):
        report = self.clean_report()
        report["results"] += [result(namespace="monitoring", name=f"w{i}") for i in range(23)]
        verdict, out = self.judge(report)
        self.assertFalse(verdict)
        self.assertIn("23 non-canary result(s)", out)
        self.assertIn("monitoring/w19", out)
        self.assertNotIn("monitoring/w20", out)
        self.assertIn("… and 3 more", out)

    def test_a_clean_canary_cannot_carry_a_missing_runtime_pod(self):
        report = self.clean_report()
        report["results"] = [r for r in report["results"] if not gate._is_runtime_pod(r)]
        verdict, out = self.judge(report)
        self.assertFalse(verdict)
        self.assertIn("evaluated by NO rule", out)


class ExclusionCoverage(unittest.TestCase):
    """ "Uncovered" and "compliant" must stop being the same signal.

    A new addon in a new namespace is a workload the policies WILL evaluate on a
    vended cluster. The canary run alone reports it only if it also happens to
    violate a rule.
    """

    def test_a_namespace_on_no_exclusion_list_fails(self):
        verdict, out = quietly(
            gate.check_namespace_coverage, {"monitoring", "brand-new"}, {"monitoring"}
        )
        self.assertFalse(verdict)
        self.assertIn("brand-new", out)

    def test_every_landed_namespace_excluded_passes(self):
        verdict, _ = quietly(
            gate.check_namespace_coverage, {"monitoring"}, {"monitoring", "kube-system"}
        )
        self.assertTrue(verdict)

    def test_an_exclusion_list_wider_than_the_fleet_is_not_this_check(self):
        """Breadth is not a failure here: a namespace excluded before its addon
        arrives is normal. Whether the six lists agree with each other is
        check_exclusion_parity's question, planted against in ExclusionListParity."""
        verdict, _ = quietly(gate.check_namespace_coverage, set(), {"monitoring"})
        self.assertTrue(verdict)


class ExclusionListParity(unittest.TestCase):
    """The six lists must agree, against a policy tree carrying a divergence.

    The exclusion list is what makes the fleet admissible at all, and it is
    hand-maintained across six files. A divergence is invisible to every other
    gate: each policy is individually valid, renders, and passes kyverno's own
    unit tests. It surfaces on a vended Deny cluster, as one workload denied
    where its siblings were admitted.

    So the divergence is planted rather than the agreement asserted. `ok` is a
    bool, and a function that returns True unconditionally satisfies every
    assertion a healthy tree can make about it.
    """

    def policies(self, docs):
        """A POLICY_DIR holding the exclusion-bearing policies.

        `docs` maps each (group, filename) pair to the policy document written
        there, so a caller states the divergence directly.
        """
        root = pathlib.Path(tempfile.mkdtemp())
        for (group, fname), doc in docs.items():
            base = root / group / "base"
            base.mkdir(parents=True, exist_ok=True)
            (base / fname).write_text(yaml.safe_dump(doc))
        return root

    def parity(self, docs):
        original = gate.POLICY_DIR
        gate.POLICY_DIR = self.policies(docs)
        try:
            return quietly(gate.check_exclusion_parity)
        finally:
            gate.POLICY_DIR = original

    def agreeing(self, namespaces=("monitoring", "kyverno")):
        return {
            (g, f): validating_policy(f.removesuffix(".yaml"), namespaces)
            for g, f in gate.EXCLUSION_POLICIES
        }

    def with_first(self, docs, **kwargs):
        """`docs` with the first policy rebuilt from `kwargs`."""
        key = gate.EXCLUSION_POLICIES[0]
        docs = dict(docs)
        docs[key] = validating_policy(key[1].removesuffix(".yaml"), **kwargs)
        return docs

    def test_six_identical_lists_agree(self):
        (ok, excluded, keys), out = self.parity(self.agreeing())
        self.assertTrue(ok, out)
        self.assertEqual(excluded, {"monitoring", "kyverno"})
        self.assertEqual(len(keys), len(gate.EXCLUSION_POLICIES))

    def test_one_list_missing_a_namespace_is_a_mismatch(self):
        """The shape that admits five workloads and denies the sixth."""
        docs = dict(self.agreeing())
        key = gate.EXCLUSION_POLICIES[2]
        docs[key] = validating_policy(key[1].removesuffix(".yaml"), ("monitoring",))
        (ok, _, _), out = self.parity(docs)
        self.assertFalse(ok)
        self.assertIn("MISMATCH", out)
        self.assertIn("missing: ['kyverno']", out)
        self.assertIn("exclusion lists diverge", out)

    def test_one_list_carrying_an_extra_namespace_is_a_mismatch(self):
        docs = dict(self.agreeing())
        key = gate.EXCLUSION_POLICIES[1]
        docs[key] = validating_policy(
            key[1].removesuffix(".yaml"), ("monitoring", "kyverno", "falco")
        )
        (ok, _, _), out = self.parity(docs)
        self.assertFalse(ok)
        self.assertIn("extra:   ['falco']", out)

    def test_order_alone_is_not_a_divergence(self):
        """NotIn takes a set of values, not a sequence."""
        docs = dict(self.agreeing())
        key = gate.EXCLUSION_POLICIES[3]
        docs[key] = validating_policy(key[1].removesuffix(".yaml"), ("kyverno", "monitoring"))
        (ok, _, _), _ = self.parity(docs)
        self.assertTrue(ok)

    def test_the_namespaces_returned_are_the_shared_baseline(self):
        """The functional half checks its coverage against this set, so a wrong
        one reports namespaces as excluded that no policy excludes."""
        (_, excluded, _), _ = self.parity(self.agreeing(("a", "b", "c")))
        self.assertEqual(excluded, {"a", "b", "c"})

    def test_a_key_is_returned_per_validation(self):
        """The canary must trip every key, read off the policies rather than
        restated — so a validation added without extending the canary fails."""
        (_, _, keys), _ = self.parity(self.agreeing())
        self.assertIn("require-readiness-probe/0", keys)

    def test_a_policy_holding_two_validations_is_refused(self):
        """Only the first failing validation is reported, so the canary could
        never prove the second fires."""
        (ok, _, keys), out = self.parity(self.with_first(self.agreeing(), validations=2))
        self.assertFalse(ok)
        self.assertIn("holds 2 validations, not one", out)
        self.assertIn(
            "require-labels/1",
            keys,
            "the second key is still expected, so the canary run fails too",
        )

    def test_a_legacy_kind_is_refused(self):
        docs = dict(self.agreeing())
        key = gate.EXCLUSION_POLICIES[0]
        docs[key] = {
            "apiVersion": "kyverno.io/v1",
            "kind": "ClusterPolicy",
            "metadata": {"name": "require-labels"},
            "spec": {"rules": []},
        }
        (ok, _, _), out = self.parity(docs)
        self.assertFalse(ok)
        self.assertIn("is a ClusterPolicy, not a ValidatingPolicy", out)


class TheExistingViolationTermIsDerived(unittest.TestCase):
    """An UPDATE turning a compliant object non-compliant must stay refused.

    No run can show it: `kyverno test` hands an UPDATE the same object twice,
    and `kyverno apply` evaluates as a background scan with no old object. So a
    term that admitted every UPDATE passes every row, and the gate holds the
    term to the one form that admits only the old object's own violation.
    """

    def parity_with_first(self, mutate):
        parity = ExclusionListParity()
        docs = dict(parity.agreeing())
        key = gate.EXCLUSION_POLICIES[0]
        doc = validating_policy(key[1].removesuffix(".yaml"))
        mutate(doc["spec"])
        docs[key] = doc
        return parity.parity(docs)

    def set_variable(self, name, expression):
        def mutate(spec):
            for v in spec["variables"]:
                if v["name"] == name:
                    v["expression"] = expression

        return mutate

    def test_the_derived_form_passes_whatever_its_line_breaks(self):
        (ok, _, _), out = self.parity_with_first(
            self.set_variable("existingViolation", " ".join(EXISTING.split()))
        )
        self.assertTrue(ok, out)

    def test_a_term_that_admits_every_update_is_refused(self):
        """The reviewer's mutation: the old-object re-check dropped."""
        (ok, _, _), out = self.parity_with_first(
            self.set_variable("existingViolation", "oldObject != null && has(oldObject.kind)")
        )
        self.assertFalse(ok)
        self.assertIn("existingViolation is not `compliant` read off oldObject", out)

    def test_a_term_that_reads_the_new_object_is_refused(self):
        (ok, _, _), out = self.parity_with_first(
            self.set_variable(
                "existingViolation", EXISTING.replace("!(oldObject.spec", "!(object.spec")
            )
        )
        self.assertFalse(ok)
        self.assertIn("existingViolation is not", out)

    def test_a_term_without_the_update_guard_is_refused(self):
        (ok, _, _), out = self.parity_with_first(
            self.set_variable("existingViolation", EXISTING.split("&&\n", 2)[-1])
        )
        self.assertFalse(ok)
        self.assertIn("existingViolation is not", out)

    def test_a_compliant_change_carried_into_the_term_passes(self):
        """The term follows the check, so changing both together is not drift."""

        def mutate(spec):
            spec["variables"] = [
                {"name": "compliant", "expression": "object.spec.replicas > 0"},
                {
                    "name": "existingViolation",
                    "expression": "oldObject != null && has(oldObject.kind) && !(oldObject.spec.replicas > 0)",
                },
            ]

        (ok, _, _), out = self.parity_with_first(mutate)
        self.assertTrue(ok, out)

    def test_a_compliant_change_not_carried_into_the_term_is_refused(self):
        (ok, _, _), out = self.parity_with_first(
            self.set_variable("compliant", "object.spec.replicas > 0")
        )
        self.assertFalse(ok)
        self.assertIn("!(oldObject.spec.replicas > 0)", out)

    def test_missing_variables_are_refused(self):
        def mutate(spec):
            del spec["variables"]

        (ok, _, _), out = self.parity_with_first(mutate)
        self.assertFalse(ok)
        self.assertIn("declares no `compliant` and `existingViolation`", out)

    def test_a_base_validation_other_than_the_two_ored_is_refused(self):
        def mutate(spec):
            spec["validations"] = [
                {"expression": "variables.existingViolation || true", "message": "m"}
            ]

        (ok, _, _), out = self.parity_with_first(mutate)
        self.assertFalse(ok)
        self.assertIn("the base validation is not", out)


class AnythingElseNarrowingTheMatchIsRefused(unittest.TestCase):
    """The exclusion is one NotIn on the namespace name, and only that.

    Each other way of narrowing a ValidatingPolicy exempts objects the namespace
    comparison cannot see, so a tree whose lists all agree could still exempt a
    namespace — or a label, or a kind — from one policy and not the others.
    """

    def parity_with(self, **narrowing):
        parity = ExclusionListParity()
        docs = parity.with_first(parity.agreeing(), **narrowing)
        return parity.parity(docs)

    def test_a_second_namespace_expression(self):
        (ok, _, _), out = self.parity_with(
            extra_expressions=[{"key": "team", "operator": "NotIn", "values": ["x"]}]
        )
        self.assertFalse(ok)
        self.assertIn("2 matchExpressions, not one", out)

    def test_an_expression_on_another_key_or_operator(self):
        parity = ExclusionListParity()
        docs = dict(parity.agreeing())
        key = gate.EXCLUSION_POLICIES[0]
        doc = validating_policy("require-labels")
        expr = doc["spec"]["matchConstraints"]["namespaceSelector"]["matchExpressions"][0]
        expr["operator"] = "In"
        docs[key] = doc
        (ok, _, _), out = parity.parity(docs)
        self.assertFalse(ok)
        self.assertIn("not kubernetes.io/metadata.name NotIn", out)

    def test_no_namespace_selector_at_all(self):
        parity = ExclusionListParity()
        docs = dict(parity.agreeing())
        key = gate.EXCLUSION_POLICIES[0]
        doc = validating_policy("require-labels")
        del doc["spec"]["matchConstraints"]["namespaceSelector"]
        docs[key] = doc
        (ok, _, _), out = parity.parity(docs)
        self.assertFalse(ok)
        self.assertIn("0 matchExpressions, not one", out)

    def test_each_other_narrowing_field(self):
        for field, value, said in (
            ("objectSelector", {"matchLabels": {"a": "b"}}, "objectSelector"),
            ("excludeResourceRules", [{"resources": ["pods"]}], "excludeResourceRules"),
            ("matchConditions", [{"name": "x", "expression": "true"}], "matchConditions"),
            ("matchLabels", {"a": "b"}, "matchLabels"),
        ):
            with self.subTest(field=field):
                (ok, _, _), out = self.parity_with(**{field: value})
                self.assertFalse(ok)
                self.assertIn(said, out)

    def test_no_readable_list_anywhere(self):
        parity = ExclusionListParity()
        docs = {}
        for g, f in gate.EXCLUSION_POLICIES:
            doc = validating_policy(f.removesuffix(".yaml"))
            del doc["spec"]["matchConstraints"]["namespaceSelector"]
            docs[(g, f)] = doc
        (ok, excluded, _), out = parity.parity(docs)
        self.assertFalse(ok)
        self.assertEqual(excluded, set())
        self.assertIn("no policy carries a readable exclusion list", out)


class TheTierSplitIsReadOffTheRender(unittest.TestCase):
    """`kyverno apply` reports `fail` under Audit and Deny alike, so the split
    between development and staging/production is asserted on the policies."""

    def write(self, docs):
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tmp:
            tmp.write("\n---\n".join(yaml.safe_dump(d) for d in docs))
        self.addCleanup(pathlib.Path(tmp.name).unlink)
        return [tmp.name]

    def overlay(self, actions, count=None, expression=gate.GRANDFATHERED, added=(), **spec):
        docs = []
        for name in [*sorted(gate.listed_policies())[:count], *added]:
            doc = validating_policy(name)
            doc["spec"]["validationActions"] = actions
            doc["spec"]["validations"][0]["expression"] = expression
            doc["spec"].update(spec)
            docs.append(doc)
        docs.append(
            {
                "apiVersion": "policies.kyverno.io/v1",
                "kind": "MutatingPolicy",
                "metadata": {"name": "m"},
                "spec": {},
            }
        )
        return self.write(docs)

    def right(self, mode, **spec):
        return self.overlay(
            gate.EXPECTED_ACTIONS[mode], expression=gate.EXPECTED_EXPRESSION[mode], **spec
        )

    def test_each_tier_carrying_its_actions_passes(self):
        for mode in gate.EXPECTED_ACTIONS:
            with self.subTest(mode=mode):
                ok, out = quietly(gate.check_validation_actions, mode, self.right(mode))
                self.assertTrue(ok, out)

    def test_admission_switched_off_is_refused_on_every_tier(self):
        """Deny with admission evaluation off denies nothing, and every run is a
        background scan, so only the rendered policy shows it."""
        for mode in gate.EXPECTED_ACTIONS:
            with self.subTest(mode=mode):
                ok, out = quietly(
                    gate.check_validation_actions,
                    mode,
                    self.right(mode, evaluation={"admission": {"enabled": False}}),
                )
                self.assertFalse(ok)
                self.assertIn("evaluation.admission.enabled false", out)

    def test_admission_left_at_its_default_passes(self):
        ok, out = quietly(
            gate.check_validation_actions, "production", self.right("production", evaluation={})
        )
        self.assertTrue(ok, out)

    def test_a_failure_policy_of_ignore_is_refused(self):
        ok, out = quietly(
            gate.check_validation_actions, "staging", self.right("staging", failurePolicy="Ignore")
        )
        self.assertFalse(ok)
        self.assertIn("failurePolicy Ignore, want Fail", out)

    def test_each_tier_carries_its_own_expression(self):
        """Audit judges the new object alone, as the legacy engine did; Deny
        admits an existing violation."""
        ok, out = quietly(
            gate.check_validation_actions,
            "development",
            self.overlay(["Audit"], expression=gate.GRANDFATHERED),
        )
        self.assertFalse(ok)
        self.assertIn("want ['variables.compliant']", out)
        ok, out = quietly(
            gate.check_validation_actions,
            "production",
            self.overlay(["Deny"], expression="variables.compliant"),
        )
        self.assertFalse(ok)
        self.assertIn(f"want ['{gate.GRANDFATHERED}']", out)

    def test_development_never_denies_and_production_never_only_audits(self):
        ok, out = quietly(gate.check_validation_actions, "development", self.overlay(["Deny"]))
        self.assertFalse(ok)
        self.assertIn("want ['Audit']", out)
        ok, out = quietly(gate.check_validation_actions, "production", self.overlay(["Audit"]))
        self.assertFalse(ok)
        self.assertIn("want ['Deny']", out)

    def test_an_added_warn_is_a_different_action_set(self):
        ok, _ = quietly(gate.check_validation_actions, "staging", self.overlay(["Deny", "Warn"]))
        self.assertFalse(ok)

    def test_an_overlay_rendering_too_few_policies_is_not_vacuously_right(self):
        ok, out = quietly(
            gate.check_validation_actions, "production", self.overlay(["Deny"], count=2)
        )
        self.assertFalse(ok)
        self.assertIn("rendered 2 ValidatingPolicies", out)

    def test_a_policy_nothing_else_reads_is_refused(self):
        """The canary breaks the policies EXCLUSION_POLICIES lists, so one it leaves
        out could refuse a ReplicaSet, or an addon, with no run showing it."""
        ok, out = quietly(
            gate.check_validation_actions,
            "staging",
            self.right("staging", added=["disallow-latest"]),
        )
        self.assertFalse(ok)
        self.assertIn("disallow-latest is not in EXCLUSION_POLICIES", out)
        self.assertEqual(out.count("not in EXCLUSION_POLICIES"), 1)

    def test_a_policy_on_pods_judges_every_controller_but_replica_sets(self):
        pods = {"resourceRules": [{"resources": ["pods", "pods/ephemeralcontainers"]}]}
        wrong = [None, [], gate.JUDGED_CONTROLLERS[1:], [*gate.JUDGED_CONTROLLERS, "replicasets"]]
        for controllers in [*wrong, gate.JUDGED_CONTROLLERS, gate.JUDGED_CONTROLLERS[::-1]]:
            with self.subTest(controllers=controllers):
                ok, out = quietly(
                    gate.check_validation_actions,
                    "production",
                    self.right(
                        "production",
                        matchConstraints=pods,
                        autogen={"podControllers": {"controllers": controllers}},
                    ),
                )
                self.assertEqual(ok, controllers not in wrong, out)
                self.assertEqual(
                    f"names the controllers {controllers}" in out, controllers in wrong
                )
        ok, out = quietly(
            gate.check_validation_actions,
            "production",
            self.right("production", matchConstraints=pods),
        )
        self.assertFalse(ok)
        self.assertIn("names the controllers None", out)


class BoundaryPoliciesDenyOnEveryTier(unittest.TestCase):
    """A boundary group's ValidatingPolicy refuses in development as it does in
    production, and `kyverno test` cannot tell a refusal from an audit."""

    def write(self, *specs, other=True):
        docs = [
            {
                "apiVersion": "policies.kyverno.io/v1",
                "kind": "ValidatingPolicy",
                "metadata": {"name": f"boundary-{i}"},
                "spec": spec,
            }
            for i, spec in enumerate(specs)
        ]
        if other:
            docs.append(
                {
                    "apiVersion": "policies.kyverno.io/v1",
                    "kind": "MutatingPolicy",
                    "metadata": {"name": "m"},
                    "spec": {"failurePolicy": "Ignore"},
                }
            )
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as tmp:
            tmp.write("\n---\n".join(yaml.safe_dump(d) for d in docs) + "\n---\n")
        self.addCleanup(pathlib.Path(tmp.name).unlink)
        return [tmp.name]

    @staticmethod
    def denying(**spec):
        return {
            "validationActions": ["Deny"],
            "failurePolicy": "Fail",
            "evaluation": {"admission": {"enabled": True}},
            **spec,
        }

    def test_a_policy_that_refuses_passes_on_every_tier(self):
        for mode in gate.EXPECTED_ACTIONS:
            with self.subTest(mode=mode):
                ok, out = quietly(gate.check_boundary_policies, mode, self.write(self.denying()))
                self.assertTrue(ok, out)
                self.assertIn("all 1 boundary ValidatingPolicies deny", out)

    def test_auditing_is_refused_in_development_too(self):
        ok, out = quietly(
            gate.check_boundary_policies,
            "development",
            self.write(self.denying(validationActions=["Audit"])),
        )
        self.assertFalse(ok)
        self.assertIn("boundary-0 has validationActions ['Audit'], want ['Deny']", out)

    def test_an_added_action_is_a_different_set(self):
        ok, _ = quietly(
            gate.check_boundary_policies,
            "production",
            self.write(self.denying(validationActions=["Deny", "Audit"])),
        )
        self.assertFalse(ok)

    def test_a_failure_policy_of_ignore_is_refused(self):
        ok, out = quietly(
            gate.check_boundary_policies,
            "staging",
            self.write(self.denying(failurePolicy="Ignore")),
        )
        self.assertFalse(ok)
        self.assertIn("boundary-0 has failurePolicy Ignore, want Fail", out)

    def test_admission_switched_off_is_refused_and_left_at_its_default_passes(self):
        off = self.denying(evaluation={"admission": {"enabled": False}})
        ok, out = quietly(gate.check_boundary_policies, "production", self.write(off))
        self.assertFalse(ok)
        self.assertIn("boundary-0 evaluates nothing at admission", out)
        ok, out = quietly(
            gate.check_boundary_policies, "production", self.write(self.denying(evaluation={}))
        )
        self.assertTrue(ok, out)

    def test_a_rule_over_every_resource_reaches_the_namespaced_ones_alone(self):
        """A namespaceSelector never skips a cluster-scoped object, and the CLI gives
        one a namespace, so no suite row shows it refused."""
        for resources, scope, held in (
            (["*"], "Namespaced", True),
            (["*"], "*", False),
            (["*"], None, False),
            (["pods"], None, True),
        ):
            with self.subTest(resources=resources, scope=scope):
                rule = {"resources": resources} | ({"scope": scope} if scope else {})
                spec = self.denying(matchConstraints={"resourceRules": [rule]})
                ok, out = quietly(gate.check_boundary_policies, "staging", self.write(spec))
                self.assertEqual(ok, held, out)
                self.assertEqual(f"with scope {scope}, want Namespaced" in out, not held)

    def test_each_wrong_policy_is_named(self):
        ok, out = quietly(
            gate.check_boundary_policies,
            "staging",
            self.write(self.denying(), {"validationActions": ["Audit"]}),
        )
        self.assertFalse(ok)
        self.assertIn("boundary-1 has validationActions ['Audit']", out)
        self.assertIn("boundary-1 has failurePolicy None, want Fail", out)
        self.assertNotIn("boundary-0", out)

    def test_an_overlay_rendering_none_is_not_vacuously_right(self):
        ok, out = quietly(gate.check_boundary_policies, "production", self.write())
        self.assertFalse(ok)
        self.assertIn("renders no ValidatingPolicy to hold", out)

    def test_the_shipped_boundary_policies_refuse(self):
        """The overlays patch nothing, so each group's base is what every tier renders."""
        for group in gate.BOUNDARY_GROUPS:
            bases = sorted((gate.POLICY_DIR / group / "base").glob("*.yaml"))
            with self.subTest(group=group):
                self.assertTrue(bases, f"{group} has no base to hold")
                ok, out = quietly(
                    gate.check_boundary_policies, "development", list(map(str, bases))
                )
                self.assertTrue(ok, out)


class TheExclusionCorpusIsReal(unittest.TestCase):
    """The six policies the parity check compares must exist to be compared."""

    def test_each_named_exclusion_policy_is_a_file_in_the_tree(self):
        for group, name in gate.EXCLUSION_POLICIES:
            path = gate.POLICY_DIR / group / "base" / name
            with self.subTest(policy=f"{group}/{name}"):
                self.assertTrue(
                    path.exists(),
                    f"{path} is named as an exclusion-bearing policy "
                    f"but does not exist, so the parity check compares "
                    f"fewer lists and reports agreement",
                )

    def test_the_shipped_policies_agree(self):
        (ok, excluded, keys), out = quietly(gate.check_exclusion_parity)
        self.assertTrue(ok, out)
        self.assertTrue(excluded)
        self.assertEqual(len(keys), len(gate.EXCLUSION_POLICIES))


def deployment(name="app", namespace="workloads", replicas=1):
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name, "namespace": namespace},
        "spec": {"replicas": replicas},
    }


class WhatReachesKyverno(unittest.TestCase):
    """The resource set the CLI loads into its in-memory API server.

    That server refuses a whole run over one object it would not hold, so what
    reaches it is decided here: only the kinds the policies evaluate, and one
    object per identity — without losing an environment's own variant.
    """

    def test_only_workload_kinds_are_handed_over(self):
        prepared = "\n---\n".join(
            yaml.safe_dump(d)
            for d in (
                deployment(),
                {
                    "apiVersion": "apiextensions.k8s.io/v1",
                    "kind": "CustomResourceDefinition",
                    "metadata": {"name": "things.example.io"},
                },
                {"apiVersion": "v1", "kind": "List", "items": []},
            )
        )
        self.assertEqual([d["kind"] for d in gate.workloads(prepared)], ["Deployment"])

    def test_an_exact_repeat_is_dropped(self):
        out = gate.distinct_identities([deployment(), deployment()])
        self.assertEqual(len(out), 1)

    def test_a_differing_repeat_is_kept_under_its_own_name(self):
        out = gate.distinct_identities([deployment(replicas=1), deployment(replicas=3)])
        self.assertEqual([d["metadata"]["name"] for d in out], ["app", "app--2"])
        self.assertEqual(
            out[1]["spec"]["replicas"], 3, "the environment's variant is the object kept, renamed"
        )
        self.assertEqual(
            out[1]["metadata"]["namespace"],
            "workloads",
            "the namespace decides the exclusion, so it never moves",
        )

    def test_the_same_name_in_another_namespace_is_not_a_repeat(self):
        out = gate.distinct_identities([deployment(), deployment(namespace="other")])
        self.assertEqual([d["metadata"]["name"] for d in out], ["app", "app"])


class TheReportOnStdout(unittest.TestCase):
    """`kyverno apply` can print notice lines on stdout ahead of the report."""

    def test_the_report_after_warning_lines_is_read(self):
        out = (
            "Warning: a.yaml: some notice the CLI printed first\n"
            '{"results": [], "summary": {"pass": 1}}\n'
        )
        self.assertEqual(gate.report_json(out), {"results": [], "summary": {"pass": 1}})

    def test_no_object_is_no_report(self):
        self.assertIsNone(gate.report_json("Warning: only a warning\n"))
        self.assertIsNone(gate.report_json(""))

    def test_an_object_that_does_not_decode_is_no_report(self):
        self.assertIsNone(gate.report_json('{"results": [\n'))


def unit(
    chart="loki",
    repo="https://grafana.github.io/helm-charts",
    path="addons/x/loki",
    namespace="monitoring",
    params=(),
):
    return gate.render_addons.Unit(
        appset="addons-x",
        chart=chart,
        version="1.0.0",
        repo=repo,
        path=path,
        params=list(params),
        namespace=namespace,
    )


DEPLOYMENT = yaml.safe_dump(deployment(name="w", namespace="monitoring"))


class Tools:
    """Stands in for `_run`: records each command and answers by its first word.

    `answers` maps helm/kustomize/kyverno to a CompletedProcess, or to a function
    of the command for a reply that depends on what was asked.
    """

    def __init__(self, **answers) -> None:
        self.answers = answers
        self.calls: list[list[str]] = []

    def __call__(self, cmd, **_):
        self.calls.append(cmd)
        answer = self.answers.get(cmd[0], completed())
        return answer(cmd) if callable(answer) else answer


class RenderingTheFleet(unittest.TestCase):
    """`render_fleet` turns the discovered units into the resource set kyverno sees.

    Each early return is a render it could not complete, and returning a count
    from one would hand the policies a fleet missing whatever came after it.
    """

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.out = self.root / "rendered"
        self.out.mkdir()

    def addon(self, path="addons/x/loki", envs=("staging", "production"), base=True):
        d = self.root / path
        d.mkdir(parents=True, exist_ok=True)
        if base:
            (d / "values.yaml").write_text("{}\n")
        for env in envs:
            (d / f"values-{env}.yaml").write_text("{}\n")

    def render(self, units, tools, skip=(), kustomize=()):
        self.fetched: list[tuple[str, str, str]] = []

        def archive(source, chart, version):
            self.fetched.append((source, chart, version))
            return pathlib.Path("cache") / f"{chart}-{version}.tgz"

        with (
            mock.patch.object(gate, "REPO_ROOT", self.root),
            mock.patch.object(gate, "discover", return_value=units),
            mock.patch.object(gate.gatelib, "chart_archive_or_exit", archive),
            mock.patch.object(gate, "SKIP_CHARTS", dict.fromkeys(skip, "reason")),
            mock.patch.object(gate, "KUSTOMIZE_WORKLOADS", list(kustomize)),
            mock.patch.object(gate, "_run", tools),
        ):
            return quietly(gate.render_fleet, self.out)

    def test_each_env_with_a_values_file_renders_into_the_destination_namespace(self):
        self.addon()
        tools = Tools(helm=completed(stdout=DEPLOYMENT))
        (count, landed), _ = self.render([unit(params=[("a.b", "1")])], tools)
        self.assertEqual(count, 2)
        self.assertEqual(landed, {"monitoring"})
        helm = tools.calls[0]
        self.assertEqual(helm[:3], ["helm", "template", "loki"])
        self.assertEqual(helm[3], str(pathlib.Path("cache") / "loki-1.0.0.tgz"))
        self.assertEqual(
            self.fetched[0], ("https://grafana.github.io/helm-charts", "loki", "1.0.0")
        )
        self.assertEqual(helm[helm.index("-n") + 1], "monitoring")
        self.assertIn("a.b=1", helm)
        self.assertTrue(helm[-1].endswith("values-staging.yaml"))
        self.assertTrue(helm[-3].endswith("values.yaml"))

    def test_the_fleet_is_written_once_per_identity_beside_the_probes(self):
        self.addon()
        self.render([unit()], Tools(helm=completed(stdout=DEPLOYMENT)))
        fleet = [d for d in yaml.safe_load_all((self.out / "fleet.yaml").read_text()) if d]
        self.assertEqual(len(fleet), 1, "two envs rendering one object is one identity")
        self.assertEqual(
            (self.out / "zz-policy-gate-canary.yaml").read_text(), gate.CANARY_MANIFEST
        )
        self.assertEqual(
            (self.out / "zz-policy-gate-runtime-pod.yaml").read_text(), gate.RUNTIME_POD_MANIFEST
        )
        self.assertEqual(
            (self.out / "zz-policy-gate-replicaset.yaml").read_text(), gate.REPLICASET_MANIFEST
        )

    def test_an_oci_chart_is_fetched_by_its_reference(self):
        self.addon(envs=("production",), base=False)
        tools = Tools(helm=completed(stdout=DEPLOYMENT))
        u = unit(chart="operator", repo="oci://ghcr.io/example/charts")
        (count, _), _ = self.render([u], tools)
        self.assertEqual(count, 1)
        self.assertEqual(
            self.fetched, [("oci://ghcr.io/example/charts/operator", "operator", "1.0.0")]
        )
        helm = tools.calls[0]
        self.assertEqual(
            sum(1 for a in helm if a == "-f"),
            1,
            "with no base values file, only the env file is passed",
        )

    def test_a_skipped_chart_and_a_unit_with_no_destination_render_nothing(self):
        tools = Tools()
        (count, landed), _ = self.render(
            [unit(chart="skipped"), unit(chart="crds", namespace="")], tools, skip=["skipped"]
        )
        self.assertEqual((count, landed), (0, set()))
        self.assertEqual(tools.calls, [])

    def test_an_element_pointing_at_no_directory_stops_the_render(self):
        (count, _), out = self.render([unit(path="addons/x/gone")], Tools())
        self.assertEqual(count, -1)
        self.assertIn("points at nothing", out)

    def test_a_failed_helm_render_stops_the_render(self):
        self.addon()
        (count, _), out = self.render([unit()], Tools(helm=completed(1, stderr="no chart")))
        self.assertEqual(count, -1)
        self.assertIn("helm render FAILED loki@1.0.0 (staging)", out)
        self.assertIn("no chart", out)

    def test_kustomize_workloads_render_per_env_or_once(self):
        tools = Tools(kustomize=completed(stdout=DEPLOYMENT))
        (count, landed), _ = self.render(
            [],
            tools,
            kustomize=[
                ("dashboards/base", "grafana-operator", False),
                ("tenants", "tenants", True),
            ],
        )
        self.assertEqual(count, 1 + len(gate.ENFORCE_ENVS))
        roots = [c[-1] for c in tools.calls]
        self.assertTrue(roots[0].endswith("dashboards/base"))
        self.assertTrue(roots[1].endswith("tenants/overlays/staging"))
        self.assertTrue(roots[2].endswith("tenants/overlays/production"))
        self.assertEqual(landed, {"monitoring"}, "the namespace a workload names is where it lands")

    def test_a_failed_kustomize_build_stops_the_render(self):
        tools = Tools(kustomize=completed(1, stderr="bad root"))
        (count, _), out = self.render(
            [], tools, kustomize=[("dashboards/base", "grafana-operator", False)]
        )
        self.assertEqual(count, -1)
        self.assertIn("kustomize build FAILED dashboards/base", out)


class BuildingAndApplyingThePolicies(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.out = pathlib.Path(tmp.name)

    def test_each_group_overlay_is_built_into_its_own_file(self):
        out = self.out
        tools = Tools(kustomize=lambda cmd: completed(stdout=f"# {cmd[-1]}\n"))
        with mock.patch.object(gate, "_run", tools):
            files = gate.build_policies("production", out)
        self.assertEqual(
            [pathlib.Path(f).name for f in files],
            [f"{g}-production.yaml" for g in gate.POLICY_GROUPS],
        )
        self.assertTrue(
            pathlib.Path(files[0])
            .read_text()
            .rstrip()
            .endswith("best-practices/overlays/production")
        )

    def test_the_groups_asked_for_are_the_ones_built(self):
        tools = Tools(kustomize=lambda cmd: completed(stdout=f"# {cmd[-1]}\n"))
        with mock.patch.object(gate, "_run", tools):
            files = gate.build_policies("staging", self.out, gate.BOUNDARY_GROUPS)
        self.assertEqual(
            [pathlib.Path(f).name for f in files],
            [f"{g}-staging.yaml" for g in gate.BOUNDARY_GROUPS],
        )
        for group, built in zip(gate.BOUNDARY_GROUPS, files, strict=True):
            self.assertTrue(
                pathlib.Path(built).read_text().rstrip().endswith(f"{group}/overlays/staging")
            )

    def test_an_overlay_that_does_not_build_cannot_be_evaluated(self):
        tools = Tools(kustomize=completed(1, stderr="missing base"))
        with mock.patch.object(gate, "_run", tools), self.assertRaises(SystemExit) as raised:
            quietly(gate.build_policies, "production", self.out)
        self.assertEqual(raised.exception.code, 2)

    def test_apply_asks_for_a_json_report_and_nothing_else(self):
        """No --audit-warn: it has no effect on ValidatingPolicy."""
        report = '{"results": [], "summary": {}}'
        tools = Tools(kyverno=completed(stdout=report))
        with mock.patch.object(gate, "_run", tools):
            parsed, proc = gate.kyverno_apply(["p.yaml"], pathlib.Path("r"))
        self.assertEqual(parsed, {"results": [], "summary": {}})
        self.assertEqual(proc.stdout, report)
        cmd = tools.calls[0]
        self.assertEqual(cmd[:3], ["kyverno", "apply", "p.yaml"])
        self.assertIn("--policy-report", cmd)
        self.assertNotIn("--audit-warn", cmd)

    def test_a_child_process_runs_under_a_deadline(self):
        proc = gate._run([sys.executable, "-c", "print('ran')"])
        self.assertEqual((proc.returncode, proc.stdout), (0, "ran\n"))
        with mock.patch.object(gate.subprocess, "run") as run:
            gate._run(["true"])
        self.assertEqual(run.call_args.kwargs["timeout"], gate.RENDER_TIMEOUT)


def controller(*args, name="kyverno-admission-controller"):
    """A Kyverno controller's Deployment, carrying `args`."""
    doc = deployment(name=name, namespace="kyverno")
    doc["spec"]["template"] = {"spec": {"containers": [{"name": "kyverno", "args": list(args)}]}}
    return doc


class ExceptionsAreHonouredInOneNamespace(unittest.TestCase):
    """A PolicyException lifts the policies this gate proves, so where Kyverno
    honours one is held in every environment's render."""

    ON = "--enablePolicyException=true"

    def problems(self, *docs):
        return gate.exception_scope_problems(yaml.safe_dump_all(docs))

    def test_one_named_namespace_passes(self):
        self.assertEqual(self.problems(controller(self.ON, "--exceptionNamespace=kyverno")), [])

    def test_a_missing_empty_or_wildcard_namespace_is_refused(self):
        for args in ((), ("--exceptionNamespace=",), ("--exceptionNamespace=*",)):
            with self.subTest(args=args):
                (problem,) = self.problems(controller(self.ON, *args))
                self.assertIn("in every namespace", problem)

    def test_the_last_of_a_repeated_flag_is_the_one_read(self):
        named, every = "--exceptionNamespace=kyverno", "--exceptionNamespace=*"
        self.assertEqual(len(self.problems(controller(self.ON, named, every))), 1)
        self.assertEqual(self.problems(controller(self.ON, every, named)), [])

    def test_each_controller_is_read(self):
        (problem,) = self.problems(
            controller(self.ON, "--exceptionNamespace=kyverno"),
            controller(self.ON, name="kyverno-reports-controller"),
        )
        self.assertIn("Deployment/kyverno-reports-controller", problem)

    def test_exceptions_turned_off_need_no_namespace(self):
        self.assertEqual(self.problems(controller("--enablePolicyException=false")), [])

    def test_a_render_without_the_switch_is_not_vacuously_right(self):
        (problem,) = self.problems(controller("--v=2"))
        self.assertIn("nothing was checked", problem)

    def scope(self, units, answers):
        with (
            mock.patch.object(gate, "discover", return_value=units),
            mock.patch.object(
                gate.render_addons, "template", side_effect=lambda _, env: answers[env]
            ),
        ):
            return quietly(gate.check_exception_scope)

    def test_every_environment_is_held_and_the_wrong_one_named(self):
        named = yaml.safe_dump(controller(self.ON, "--exceptionNamespace=kyverno"))
        answers = dict.fromkeys(gate.EXPECTED_ACTIONS, (True, "rendered", named))
        units = [unit(), unit(chart="kyverno")]
        self.assertTrue(self.scope(units, answers)[0])
        answers["development"] = (True, "rendered", yaml.safe_dump(controller(self.ON)))
        ok, out = self.scope(units, answers)
        self.assertFalse(ok)
        self.assertIn("FAIL  development", out)
        self.assertIn("OK    production", out)

    def test_a_failed_render_is_not_a_pass(self):
        answers = dict.fromkeys(gate.EXPECTED_ACTIONS, (False, "helm said no", ""))
        ok, out = self.scope([unit(chart="kyverno")], answers)
        self.assertFalse(ok)
        self.assertIn("helm said no", out)

    def test_a_fleet_without_kyverno_is_not_a_pass(self):
        self.assertFalse(self.scope([unit()], {})[0])


def filters(*entries, **settings):
    """Kyverno's ConfigMap as its chart renders it, listing `entries`."""
    data = {"resourceFilters": " ".join(entries), **gate.LETS_PAST, **settings}
    return {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": "kyverno", "namespace": "kyverno"},
        "data": {key: value for key, value in data.items() if value is not None},
    }


class NothingAPolicyJudgesIsAdmittedUnread(unittest.TestCase):
    """A request one of Kyverno's filters matches is admitted before any policy is
    read, so a policy on a filtered kind reads ready and refuses nothing."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = pathlib.Path(tmp.name)
        self.policy("a-practice", ["kube-system", "kyverno", "monitoring"], "deployments")
        self.policy("a-signature", ["kube-system", "kyverno"], "pods", "pods/ephemeralcontainers")
        self.policy("a-boundary", None, "*")
        self.write("a-group", "kustomization", {"kind": "Kustomization", "resources": []})

    def write(self, group, name, doc):
        base = self.dir / group / "base"
        base.mkdir(parents=True, exist_ok=True)
        (base / f"{name}.yaml").write_text(yaml.safe_dump(doc))

    def policy(self, name, excluded, *resources):
        doc = validating_policy(name, excluded or ())
        constraints = doc["spec"]["matchConstraints"]
        constraints["resourceRules"][0]["resources"] = list(resources)
        if excluded is None:
            constraints["namespaceSelector"] = {"matchLabels": {"component": "tenant"}}
        self.write(name, name, doc)

    def problems(self, *docs):
        with mock.patch.object(gate, "POLICY_DIR", self.dir):
            return gate.filter_problems(yaml.safe_dump_all(docs))

    def test_the_policies_and_the_namespaces_all_of_them_leave_alone_are_read(self):
        with mock.patch.object(gate, "POLICY_DIR", self.dir):
            matched, unreached = gate.policy_reach()
        self.assertEqual(
            matched, {"a-practice": {"deployments"}, "a-signature": {"pods"}, "a-boundary": {"*"}}
        )
        self.assertEqual(unreached, {"kube-system", "kyverno"})

    def test_policies_with_no_exclusion_list_leave_no_namespace_alone(self):
        for name in ("a-practice", "a-signature"):
            (self.dir / name / "base" / f"{name}.yaml").unlink()
        (problem,) = self.problems(filters("[*/*,kyverno,*]"))
        self.assertIn("[*/*,kyverno,*] admits */*", problem)

    def test_a_kind_no_policy_judges_and_a_namespace_none_reaches_pass(self):
        self.assertEqual(
            self.problems(
                {"kind": "ConfigMap", "metadata": {"name": "another"}},
                filters("[Event,*,*]", "[Node/?*,*,*]", "[*/*,kyverno,*]", "[Pod,kube-system,*]"),
            ),
            [],
        )

    def test_any_other_kind_is_refused_whatever_name_it_carries(self):
        for entry in (
            "[ReplicaSet,*,*]",
            "[Pod/binding,*,*]",
            "[*/*,*,*]",
            "[*,tenants-*,*]",
            "[Deployment,*,chat]",
            "[Pod,monitoring,*]",
        ):
            with self.subTest(entry=entry):
                (problem,) = self.problems(filters("[Event,*,*]", entry))
                self.assertIn(f"{entry} admits {entry[1:].split(',')[0]} with no policy", problem)

    def test_a_listed_kind_a_policy_names_is_refused(self):
        self.policy("a-node-rule", ["kube-system", "kyverno"], "nodes/status")
        problems = self.problems(filters("[Event,*,*]", "[Node,*,*]", "[Node/?*,*,*]"))
        self.assertEqual(len(problems), 2)
        for problem in problems:
            self.assertIn("a-node-rule matches nodes", problem)

    def test_an_entry_of_another_shape_is_refused(self):
        for entry in ("[Event]", "[Event,*]", "[Event,*,*,*]"):
            with self.subTest(entry=entry):
                (problem,) = self.problems(filters(entry))
                self.assertIn("is not a kind, a namespace and a name", problem)

    def test_only_a_config_map_carries_the_list(self):
        other = {**filters("[Pod,*,*]"), "kind": "Secret"}
        self.assertEqual(self.problems(other, filters("[Event,*,*]")), [])
        self.assertIn("nothing was checked", self.problems(other)[0])

    def test_a_render_with_no_filters_is_not_vacuously_right(self):
        for doc in (filters(), {"kind": "ConfigMap"}, controller("--v=2")):
            with self.subTest(doc=doc):
                (problem,) = self.problems(doc)
                self.assertIn("nothing was checked", problem)

    def test_every_environment_is_held(self):
        answers = dict.fromkeys(
            gate.EXPECTED_ACTIONS, (True, "rendered", yaml.safe_dump(filters("[Event,*,*]")))
        )
        staging = filters("[Pod,*,*]", excludeRoles="tenants-alpha:deployer")
        answers["staging"] = (True, "rendered", yaml.safe_dump(staging))
        with (
            mock.patch.object(gate, "POLICY_DIR", self.dir),
            mock.patch.object(gate, "discover", return_value=[unit(chart="kyverno")]),
            mock.patch.object(
                gate.render_addons, "template", side_effect=lambda _, env: answers[env]
            ),
        ):
            ok, out = quietly(gate.check_unread_writes)
        self.assertFalse(ok)
        self.assertIn("FAIL  staging: [Pod,*,*]", out)
        self.assertIn("FAIL  staging: the ConfigMap has excludeRoles", out)
        self.assertIn("OK    production", out)

    def bypasses(self, *docs):
        return gate.bypass_problems(yaml.safe_dump_all(docs))

    def test_the_settings_the_catalog_runs_pass(self):
        other = {"kind": "ConfigMap", "metadata": {"name": "kyverno-metrics"}, "data": {"a": "b"}}
        on = controller("--forceFailurePolicyIgnore=false")
        self.assertEqual(
            self.bypasses(other, {"kind": "ConfigMap"}, filters("[Event,*,*]"), on, controller()),
            [],
        )

    def test_any_other_value_of_a_setting_that_lets_a_write_past_is_refused(self):
        for setting, value in (
            ("excludeGroups", None),
            ("excludeGroups", "system:nodes,system:serviceaccounts:argocd"),
            ("excludeUsernames", "system:serviceaccount:argocd:argocd-application-controller"),
            ("excludeRoles", "tenants-alpha:deployer"),
            ("excludeClusterRoles", "edit"),
            ("matchConditions", '[{"name":"n","expression":"false"}]'),
            ("webhooks", None),
            ("webhooks", '{"objectSelector":{"matchLabels":{"checked":"yes"}}}'),
        ):
            with self.subTest(setting=setting, value=value):
                (problem,) = self.bypasses(filters("[Event,*,*]", **{setting: value}))
                self.assertIn(f"has {setting} {value}, want {gate.LETS_PAST[setting]}", problem)

    def test_a_policy_admitting_what_kyverno_does_not_answer_is_refused(self):
        on, off = "--forceFailurePolicyIgnore=true", "--forceFailurePolicyIgnore=false"
        (problem,) = self.bypasses(filters("[Event,*,*]"), controller(off, on))
        self.assertIn("Deployment/kyverno-admission-controller runs every policy at", problem)
        self.assertEqual(self.bypasses(filters("[Event,*,*]"), controller(on, off)), [])

    def test_the_shipped_policies_leave_the_system_namespaces_alone(self):
        matched, unreached = gate.policy_reach()
        self.assertEqual(unreached, {"kube-node-lease", "kube-public", "kube-system", "kyverno"})
        self.assertIn("replicasets", matched["restrict-gateway-proxy-labels"])
        self.assertIn("bindings", matched["restrict-gateway-proxy-labels"])


class TheWholeRun(unittest.TestCase):
    """`main` passes only when parity, coverage, the tier split, the boundary
    policies, the exception namespace, what Kyverno admits unread and both
    kyverno runs all hold."""

    RULES = {"require-readiness-probe/0"}

    def run_main(
        self,
        count=gate.MIN_RENDERED,
        parity=True,
        coverage=True,
        verdicts=(True, True),
        actions=True,
        boundary=True,
        exceptions=True,
        unread=True,
    ):
        judged = iter(verdicts)
        with (
            mock.patch.object(gate.gatelib, "require"),
            mock.patch.object(
                gate, "check_exclusion_parity", return_value=(parity, {"monitoring"}, self.RULES)
            ),
            mock.patch.object(gate, "render_fleet", return_value=(count, {"monitoring"})),
            mock.patch.object(gate, "check_namespace_coverage", return_value=coverage),
            mock.patch.object(
                gate,
                "build_policies",
                side_effect=lambda mode, _, groups=gate.POLICY_GROUPS: [
                    f"{mode}.yaml" if groups == gate.POLICY_GROUPS else f"{mode}-boundary.yaml"
                ],
            ),
            mock.patch.object(gate, "check_validation_actions", return_value=actions),
            mock.patch.object(gate, "check_boundary_policies", return_value=boundary) as bounded,
            mock.patch.object(gate, "check_exception_scope", return_value=exceptions),
            mock.patch.object(gate, "check_unread_writes", return_value=unread),
            mock.patch.object(
                gate, "kyverno_apply", return_value=({"results": []}, completed())
            ) as apply,
            mock.patch.object(gate, "judge", side_effect=lambda *a, **k: next(judged)),
        ):
            code, out = quietly(gate.main)
        self.bounded = bounded
        return code, out, apply

    def test_everything_holding_passes(self):
        code, out, apply = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("Policy-admission gate PASSED", out)
        self.assertEqual(
            [c.args[0] for c in apply.call_args_list],
            [["production.yaml"], ["development.yaml"]],
            "the Deny overlay first, then the Audit overlay",
        )
        self.assertEqual(
            [c.args for c in self.bounded.call_args_list],
            [(mode, [f"{mode}-boundary.yaml"]) for mode in gate.EXPECTED_ACTIONS],
            "every tier's boundary overlay is held, development's included",
        )

    def test_any_one_failing_fails_the_run(self):
        for case in (
            {"parity": False},
            {"coverage": False},
            {"actions": False},
            {"boundary": False},
            {"exceptions": False},
            {"unread": False},
            {"verdicts": (False, True)},
            {"verdicts": (True, False)},
        ):
            with self.subTest(**{k: str(v) for k, v in case.items()}):
                code, out, _ = self.run_main(**case)
                self.assertEqual(code, 1)
                self.assertIn("Policy-admission gate FAILED", out)

    def test_a_render_failure_fails_before_kyverno_runs(self):
        code, _, apply = self.run_main(count=-1)
        self.assertEqual(code, 1)
        apply.assert_not_called()

    def test_a_fleet_under_the_floor_cannot_be_judged(self):
        """The canary and runtime pod keep every rule assertion green over any
        fleet, so a render of almost nothing would otherwise read as clean."""
        code, out, apply = self.run_main(count=gate.MIN_RENDERED - 1)
        self.assertEqual(code, gate.gatelib.CANNOT_RUN)
        self.assertIn("below the floor", out)
        apply.assert_not_called()


if __name__ == "__main__":
    unittest.main()
