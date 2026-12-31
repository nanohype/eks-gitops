#!/usr/bin/env python3
"""Policy-admission gate — render the addon fleet and prove no addon is denied by
this repo's own Kyverno policies on an Enforce-tier cluster.

WHY THIS EXISTS
    The catalog's core promise is that a vended cluster works. On staging and
    production the Kyverno ValidatingPolicies run at Deny (the overlays set
    validationActions to [Deny]), so a workload that violates a policy is DENIED
    at admission — a first CREATE has no old object, and the existing-violation
    allowance each validation carries only grandfathers objects that already
    exist.

    require-labels (Deployment/StatefulSet/DaemonSet must carry the 5-label org
    tier), require-readiness-probe, require-liveness-probe,
    require-run-as-non-root, require-cpu-limit and require-memory-limit all carry
    a hand-maintained namespace exclusion list. The addon fleet cannot
    satisfy these policies: upstream charts never stamp the org
    platform.nanohype.dev/* labels, security agents need root/host access, and batch jobs have no service-style probes. If an addon
    lands in a namespace that is NOT on the exclusion list, its Deployment/
    DaemonSet is denied — and nothing before this gate would have caught it. The
    policies render clean, kubeconform clean, and kyverno's own unit tests pass;
    the contradiction only surfaces when the addon meets the policy on a real
    Enforce cluster.

WHAT IT DOES
    1. STRUCTURAL — parses the six exclusion-bearing base policies and asserts
       every policy's namespace exclusion list is IDENTICAL, and that nothing
       else narrows what a policy matches. The lists diverging is itself the bug
       class (a namespace excluded from five policies but not the sixth), so they
       are pinned equal here. It also derives each policy's existing-violation
       term from its `compliant` term and requires the two to agree (see
       existing_violation_problems): no `kyverno` run can show an UPDATE that
       turns a compliant object non-compliant, so the term is held to its form.
    2. FUNCTIONAL — discovers every Helm addon from the ApplicationSets (the same
       discovery scripts/render-addons.py uses — the single source of truth),
       renders each into its real ArgoCD destination namespace with base + each
       Enforce environment's values, adds the Kustomize-sourced workload that
       lands pods (the grafana dashboards' token rotator), then runs
       `kyverno apply` against the Deny overlay of the
       best-practices + pod-security policies. Any denial fails the build. It also
       runs the Audit overlay (development) to prove it matches the same
       validations, and asserts structurally that each overlay sets the
       validationActions its environment is meant to have — [Audit] on dev,
       [Deny] on staging/prod — along with failurePolicy Fail, admission
       evaluation left on, and the validation expression that tier carries.
       (`kyverno apply` reports a ValidatingPolicy
       violation as `fail` under either action; its --audit-warn does nothing for
       ValidatingPolicy in 1.20, so the action cannot be read off the report.)
       The networking and identity groups' ValidatingPolicies hold a boundary
       instead, who may write a tenant's network policy, a provider its
       namespace reads secrets through or the labels that say whose the
       namespace is, and are held to [Deny], failurePolicy Fail and admission on
       in every overlay, development's included.
    3. CANARY — the functional half is rendered alongside a deliberately
       non-compliant workload in a namespace on no exclusion list, and the run is
       required to report exactly that one resource failing exactly the
       validations the structural half found. See "WHY THE CANARY" below.
    4. COVERAGE — asserts every namespace the fleet lands a workload kind in is on
       the exclusion list, so a new addon in a new namespace is reported here as
       uncovered rather than evaluated for real on a vended cluster.
    5. RUNTIME POD — the mirror image of the canary. Everything above is built
       from committed manifests, so a pod a CONTROLLER creates at runtime is
       invisible to all of it. One Argo-shaped workflow pod rides along and must
       be ADMITTED, and must be shown to have been evaluated. See "WHY THE
       RUNTIME POD". So does a ReplicaSet with the canary's own pod template,
       which no validation may refuse. See "WHY THE REPLICASET".
    6. EXCEPTIONS — a PolicyException lifts these policies for whatever it
       matches, so who may exempt a workload is part of what they enforce. In
       every environment, each Kyverno container that turns exceptions on must
       name the one namespace it honours them in: Kyverno reads a missing or
       empty `--exceptionNamespace`, or `*`, as every namespace.
    7. UNREAD WRITES — Kyverno's ConfigMap lists `[kind,namespace,name]` filters,
       and a request one matches is admitted before any policy is read. A policy
       that matches a filtered kind registers, reads ready and passes its suite,
       and refuses nothing: neither `kyverno test` nor `kyverno apply` reads the
       list. In every environment, each filter must name a namespace no policy
       here reaches, or a kind none judges (UNJUDGED), which no policy's rules
       may name. The ConfigMap's other settings that let a write past, a writer
       it excludes or a selector it puts on every webhook, must read as
       LETS_PAST has them, and `--forceFailurePolicyIgnore`, which has the API
       server admit what Kyverno does not answer, must be off.

WHY THE CANARY
    Without it this gate passed while evaluating NOTHING. Every namespace the
    fleet renders into is on the 25-namespace exclusion list, so Kyverno correctly
    matched zero resources and reported `pass: 0, fail: 0, warn: 0, error: 0,
    skip: 0` — and the gate, whose only verdict was `kyverno apply`'s exit code,
    called that "no addon denied".

    "Every addon is properly excluded", "the engine loaded no resources" and "the
    policy build produced no rules" are the same output, and an exit code cannot
    tell them apart. The canary separates them: it is the one resource that MUST
    be denied, so a run that does not deny it has not evaluated anything, and the
    gate says so instead of passing.

    That makes the exit code useless (it is now permanently non-zero), so the
    verdict is parsed out of `--policy-report --output-format json` per resource
    and per rule. The canary is generated here rather than committed as a manifest:
    ArgoCD watches this repo, and a root-running probe-less Deployment sitting in a
    synced path is a hazard the gate does not need.

WHY THE RUNTIME POD
    The canary proves the gate evaluated SOMETHING. It cannot prove the gate
    evaluated everything that meets these policies on a real cluster, because the
    render only ever produces what a chart or kustomize root emits — and a
    controller that creates pods at runtime emits nothing at render time.

    require-probes (now require-readiness-probe and require-liveness-probe)
    matched `Pod` and denied every Argo Workflows step pod at Enforce. The eval
    tier could not start on staging or production, and no gate
    in this repo could see it: eval-runner receives no rendered workload, so it
    was never on the exclusion list and never showed up as uncovered either. The
    coverage check reports namespaces the fleet RENDERS into; this reports what
    happens to a pod nobody renders.

    The verdict is two-sided on purpose. "No rule denied it" and "no rule ever
    saw it" are the same empty result set, and the second is the failure being
    guarded against — so admission alone is not enough, the pod must also be
    observed passing at least one rule.

WHY THE REPLICASET
    An object that violated a policy before Deny reached its cluster stays
    updatable (`existingViolation`), so a Deployment that predates Deny can still
    be given a new image. Its rollout is a ReplicaSet the deployment controller
    CREATES, which no update allowance covers: a validation that refuses one
    leaves the Deployment admitted and its rollout stalled, with nothing in git
    to change. The Deployment is what these policies judge, and its ReplicaSet is
    its copy. Kyverno derives a rule for ReplicaSets from any policy that matches
    pods and names no controllers, so the property is held on what the run
    reports, and on the controllers a policy on pods names (JUDGED_CONTROLLERS).
    Nothing has to pass here, unlike for the runtime pod: the canary carries the
    same template, and its refusals show that the run evaluated it. Every policy
    of the two groups is one the canary breaks, so none is missed: an overlay
    that renders one EXCLUSION_POLICIES does not list fails.

SCOPE
    Addons only — the fleet the exclusion lists govern. Tenant workloads (druid,
    the apps-tenants matrix) are the intended SUBJECT of these policies: they must
    comply, and that is the tenant chart's responsibility, gated on the tenant's
    own render path, not here. Git-sourced addons (the agent operator, pulled from
    eks-agent-platform) render in their own repo's CI; here they are covered by
    namespace exclusion only. render-addons.SKIP_CHARTS, which would carve out any
    chart credential-less CI cannot pull, is currently EMPTY — every addon in the
    catalog is rendered and evaluated here.
"""

from __future__ import annotations

import dataclasses
import importlib.util
import json
import pathlib
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable, Iterator, Sequence, Set

import gatelib
import yaml

# Helm charts occasionally emit the YAML `=` default-value sentinel (e.g. `- =`
# inside a ConfigMap payload). PyYAML's SafeLoader has no constructor for it and
# raises; the rendered text is only inspected for kind/namespace here, so map the
# sentinel to its literal scalar rather than fail the parse.
yaml.SafeLoader.add_constructor(
    "tag:yaml.org,2002:value",
    # The value tag only ever produces a ScalarNode; PyYAML's stub types the
    # callback's node as the base Node, which construct_scalar does not accept.
    lambda loader, node: loader.construct_scalar(node),  # type: ignore[arg-type]
)

# Reuse render-addons' discovery and its SKIP_CHARTS — the ApplicationSets are the
# one source of truth for what the fleet is and where each addon lands. The module
# file is hyphenated (render-addons.py), so it is loaded by path rather than
# imported by name.
_ra_path = pathlib.Path(__file__).resolve().parent / "render-addons.py"
_spec = importlib.util.spec_from_file_location("render_addons", _ra_path)
assert _spec and _spec.loader, f"{_ra_path} is not loadable as a module"
render_addons = importlib.util.module_from_spec(_spec)
sys.modules["render_addons"] = render_addons  # dataclass resolves annotations here
_spec.loader.exec_module(render_addons)
REPO_ROOT = render_addons.REPO_ROOT

# Seconds one helm render, kustomize build or kyverno apply may run before the
# gate gives up on it. A subprocess with no deadline turns a stalled command into
# a job that hangs until the CI runner's own ceiling, with no diagnostic naming
# the command. Chart archives are read through registry.py, which bounds its own
# reads, so helm here renders an archive already on disk.
RENDER_TIMEOUT = 300
SKIP_CHARTS = render_addons.SKIP_CHARTS
discover = render_addons.discover

POLICY_DIR = REPO_ROOT / "policies" / "kyverno"

# The six policies whose exclusion lists must agree, as (group, file) pairs.
EXCLUSION_POLICIES = [
    ("best-practices", "require-labels.yaml"),
    ("best-practices", "require-readiness-probe.yaml"),
    ("best-practices", "require-liveness-probe.yaml"),
    ("pod-security-standards", "require-non-root.yaml"),
    ("pod-security-standards", "require-cpu-limit.yaml"),
    ("pod-security-standards", "require-memory-limit.yaml"),
]

# The label the API server stamps on every Namespace with its own name: a NotIn
# on it is the namespace-name exclusion the policies share.
NAMESPACE_NAME_LABEL = "kubernetes.io/metadata.name"

# The validationActions each overlay must set on every ValidatingPolicy it
# renders. `kyverno apply` cannot tell Audit from Deny (see main), so the split
# between the tiers is asserted here, on the rendered policies themselves.
EXPECTED_ACTIONS = {
    "development": ["Audit"],
    "staging": ["Deny"],
    "production": ["Deny"],
}

# The validation expression each overlay renders on every exclusion-bearing
# ValidatingPolicy. The base admits an UPDATE to an object that already violated
# (`existingViolation`, the legacy allowExistingViolations); the legacy engine
# applied that under Enforce only, so the Audit tier judges the new object alone.
GRANDFATHERED = "variables.compliant || variables.existingViolation"
EXPECTED_EXPRESSION = {
    "development": "variables.compliant",
    "staging": GRANDFATHERED,
    "production": GRANDFATHERED,
}

# The pod controllers a policy on pods judges as well, each by its pod template:
# the ones Kyverno derives a rule for by default, less ReplicaSets (see "WHY THE
# REPLICASET").
JUDGED_CONTROLLERS = ["cronjobs", "daemonsets", "deployments", "jobs", "statefulsets"]

# Matches `object.` where it is not the tail of `oldObject.` or another name.
OBJECT_REF = re.compile(r"(?<![\w.])object\.")

# The two policy groups that carry the exclusion-bearing validation policies and
# ship both an Audit (development) and Deny (staging/production) overlay.
POLICY_GROUPS = ["best-practices", "pod-security-standards"]

# The groups whose ValidatingPolicies hold a boundary rather than a practice:
# who may write something, not how a workload is shaped. They deny on every
# environment, because a development cluster's tenants are tenants, so the
# Audit/Deny split above does not reach them.
BOUNDARY_GROUPS = ["networking", "identity"]

# Deny runs on staging + production; both set the base policies to [Deny].
ENFORCE_ENVS = ["staging", "production"]

# What a filter may admit in any namespace without a policy being read, as the
# Kyverno chart spells each kind, with the resource a policy's rules would match it
# by. They are cluster-scoped kinds, reviews the API server answers and never
# stores, Events, and Kyverno's own reports. No policy here judges one: those
# whose rules match every resource pick other kinds in their match conditions.
UNJUDGED = {
    "APIService": "apiservices",
    "APIService/?*": "apiservices",
    "ClusterEphemeralReport": "clusterephemeralreports",
    "ClusterRole": "clusterroles",
    "ClusterRoleBinding": "clusterrolebindings",
    "EphemeralReport": "ephemeralreports",
    "Event": "events",
    "Node": "nodes",
    "Node/?*": "nodes",
    "SelfSubjectAccessReview": "selfsubjectaccessreviews",
    "SubjectAccessReview": "subjectaccessreviews",
    "TokenReview": "tokenreviews",
}

# One filter: what stands between a pair of brackets, as Kyverno reads the list.
FILTER = re.compile(r"\[([^\[\]]*)\]")

# The ConfigMap's other settings that let a write past every policy, each with the
# value the catalog runs it at, None for one the render leaves out. A writer
# Kyverno excludes is judged by nothing, and only nodes are: the API server's
# node restriction holds a kubelet to the pods on its own node and lets it change
# none of their labels. What `webhooks` selects goes on every webhook Kyverno
# registers, and it leaves out the two namespaces every policy here does.
LETS_PAST = {
    "excludeGroups": "system:nodes",
    "excludeUsernames": None,
    "excludeRoles": None,
    "excludeClusterRoles": None,
    "matchConditions": None,
    "webhooks": json.dumps(
        {
            "namespaceSelector": {
                "matchExpressions": [
                    {"key": NAMESPACE_NAME_LABEL, "operator": "NotIn", "values": [namespace]}
                    for namespace in ("kube-system", "kyverno")
                ],
                "matchLabels": None,
            }
        },
        separators=(",", ":"),
    ),
}

# A floor on addon×env manifests rendered. Set well under what the catalog
# produces; see the note at the comparison for why it is a number rather than a
# quantity derived from the same walk.
MIN_RENDERED = 40

# Kinds Kyverno's workload policies (and their autogen pod-controller variants)
# evaluate. Namespace-scoped, so they must carry metadata.namespace for the
# exclusion match to fire — helm -n stamps it on most charts; this backfills any
# the chart left unqualified so the gate never under-reports. ReplicationController
# stays although Kyverno 1.20's CEL autogen derives no RC variant, so no policy
# matches the RC object itself: the Pods it creates are matched by the Pod rules,
# so the namespace it lands in must still be covered.
WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "StatefulSet",
    "DaemonSet",
    "ReplicaSet",
    "ReplicationController",
    "Job",
    "CronJob",
}

# Kustomize-sourced addon workloads that render pods but carry no Helm chart, so
# discover() (chart-keyed) never sees them: (kustomize root relative to repo,
# destination namespace, per-env overlays or None for an env-agnostic root).
KUSTOMIZE_WORKLOADS = [
    ("dashboards/base", "grafana-operator", False),
]

# ── The canary ──────────────────────────────────────────────────────────
# The gate's proof that it evaluated anything. A Deployment in a namespace on NO
# exclusion list, violating every exclusion-bearing validation at once: no org
# label tier, no probes, no resource limits, root user. Every validation the
# structural half finds must report it, in both overlays.
#
# A Deployment (not a bare Pod) because the policies match pod CONTROLLERS —
# directly, or through the autogen variants Kyverno derives from a Pod policy —
# and a Pod canary would prove the Pod validations fire while leaving the
# controller variants, which are what actually meet the fleet, unexercised.
#
# A ValidatingPolicy reports only the FIRST validation that fails. A policy with
# two would let the canary reach the first and never the second, so every
# exclusion-bearing policy holds exactly one, and the structural half refuses
# more (see check_exclusion_parity).
CANARY_NAMESPACE = "policy-gate-canary"
CANARY_NAME = "policy-gate-canary"


def _noncompliant(kind: str, name: str) -> str:
    """A pod controller in the canary's namespace whose pods satisfy no policy."""
    return f"""apiVersion: apps/v1
kind: {kind}
metadata:
  name: {name}
  namespace: {CANARY_NAMESPACE}
spec:
  replicas: 1
  selector:
    matchLabels:
      app: {name}
  template:
    metadata:
      labels:
        app: {name}
    spec:
      containers:
        - name: canary
          image: registry.k8s.io/pause:3.10
          securityContext:
            runAsNonRoot: false
            runAsUser: 0
"""


CANARY_MANIFEST = _noncompliant("Deployment", CANARY_NAME)

# ── The ReplicaSet ──────────────────────────────────────────────────────
# What the deployment controller creates to roll out a Deployment that predates
# Deny: the canary's template under the one kind these policies leave alone, so
# what tells the object every validation must refuse from the one none may is its
# kind.
REPLICASET_NAME = "policy-gate-rollout"
REPLICASET_MANIFEST = _noncompliant("ReplicaSet", REPLICASET_NAME)

# ── The runtime pod ─────────────────────────────────────────────────────
# The fleet render is built from charts and kustomize roots, so every resource
# this gate sees is a manifest somebody committed. That is a blind spot with a
# shape: pods created at RUNTIME by a controller are never rendered by anything,
# meet the policies for the first time on a live Enforce cluster, and are denied
# where no CI run can observe it.
#
# That is exactly how require-probes (now the two probe policies) came to deny
# the whole eval tier. Argo
# Workflows creates a step pod per template — `init`, `wait` and `main`
# containers, none of which carry probes, none of which can — in the eval-runner
# namespace, which is on no exclusion list because the operator's chart renders
# no workload there for the gate to have noticed.
#
# So the gate now carries one, shaped the way Argo actually builds it, and
# requires it to be ADMITTED. The assertion is deliberately two-sided (see
# judge): it must produce at least one `pass`, which is what proves it was
# loaded and evaluated rather than quietly missing, and zero denials.
#
# Its namespace is NOT added to `landed`. eval-runner belongs on no exclusion
# list precisely because these pods are meant to comply on their own merits —
# recording it would invert the claim this check exists to make.
#
# The operator submits every run under its Platform's own eval ServiceAccount,
# eval-<platform>, which it creates in that namespace, so the pod names eval-ops:
# the account of ops, the one Platform this catalog declares.
RUNTIME_POD_NAMESPACE = "eval-runner"
RUNTIME_POD_NAME = "policy-gate-runtime-pod"
RUNTIME_POD_MANIFEST = f"""apiVersion: v1
kind: Pod
metadata:
  name: {RUNTIME_POD_NAME}
  namespace: {RUNTIME_POD_NAMESPACE}
  labels:
    workflows.argoproj.io/workflow: {RUNTIME_POD_NAME}
    workflows.argoproj.io/completed: "false"
spec:
  restartPolicy: Never
  serviceAccountName: eval-ops
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    runAsGroup: 1000
    fsGroup: 1000
    seccompProfile:
      type: RuntimeDefault
  initContainers:
    - name: init
      image: quay.io/argoproj/argoexec:v3.7.3
      command: ["argoexec", "init"]
      resources:
        requests: {{cpu: 10m, memory: 64Mi}}
        limits: {{cpu: 100m, memory: 256Mi}}
      securityContext:
        allowPrivilegeEscalation: false
        runAsNonRoot: true
        runAsUser: 8737
        seccompProfile:
          type: RuntimeDefault
        capabilities:
          drop: ["ALL"]
  containers:
    - name: wait
      image: quay.io/argoproj/argoexec:v3.7.3
      command: ["argoexec", "wait"]
      resources:
        requests: {{cpu: 10m, memory: 64Mi}}
        limits: {{cpu: 100m, memory: 256Mi}}
      securityContext:
        allowPrivilegeEscalation: false
        runAsNonRoot: true
        runAsUser: 8737
        seccompProfile:
          type: RuntimeDefault
        capabilities:
          drop: ["ALL"]
    - name: main
      image: ghcr.io/nanohype/eks-agent-platform/eval-runner:0.1.3
      command: ["/bin/sh", "-c", "true"]
      resources:
        requests: {{cpu: 100m, memory: 256Mi}}
        limits: {{cpu: "1", memory: 1Gi}}
      securityContext:
        allowPrivilegeEscalation: false
        runAsNonRoot: true
        runAsUser: 1000
        seccompProfile:
          type: RuntimeDefault
        capabilities:
          drop: ["ALL"]
"""


def _run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    kw.setdefault("timeout", RENDER_TIMEOUT)
    return gatelib.run(cmd, what=" ".join(cmd[:2]), **kw)


def exclusion_of(doc: dict) -> tuple[list[str] | None, list[str]]:
    """The namespace names a ValidatingPolicy excludes, and what else narrows it.

    The shared exclusion is ONE matchExpression on the namespace-name label with
    operator NotIn. Anything else that narrows what the policy matches — another
    expression, an objectSelector, a matchCondition, excludeResourceRules, a
    namespace matchLabels — is reported as a problem rather than folded in:
    each of those exempts objects the parity comparison cannot see, which is the
    drift this check exists to stop. Returns (names or None, problems).
    """
    spec = doc.get("spec") or {}
    mc = spec.get("matchConstraints") or {}
    problems: list[str] = []
    for field in ("objectSelector", "excludeResourceRules"):
        if mc.get(field):
            problems.append(f"matchConstraints.{field} narrows the match")
    if spec.get("matchConditions"):
        problems.append("matchConditions narrow the match")
    selector = mc.get("namespaceSelector") or {}
    if selector.get("matchLabels"):
        problems.append("namespaceSelector.matchLabels narrows the match")
    exprs = selector.get("matchExpressions") or []
    if len(exprs) != 1:
        problems.append(f"namespaceSelector carries {len(exprs)} matchExpressions, not one")
        return None, problems
    expr = exprs[0]
    if expr.get("key") != NAMESPACE_NAME_LABEL or expr.get("operator") != "NotIn":
        problems.append(
            f"the namespaceSelector expression is {expr.get('key')} "
            f"{expr.get('operator')}, not {NAMESPACE_NAME_LABEL} NotIn"
        )
        return None, problems
    return sorted(set(expr.get("values") or [])), problems


def _normalise(expression: str) -> str:
    return " ".join(str(expression).split())


def existing_violation_problems(doc: dict) -> list[str]:
    """What is wrong with a policy's emulation of allowExistingViolations.

    The term may admit an UPDATE only when the OLD object fails the same check
    the new one is held to. Its other direction — an UPDATE that turns a
    compliant object non-compliant is refused — has no test: `kyverno test` sets
    object and oldObject to the same resource for an UPDATE, and `kyverno apply`
    evaluates as a background scan with no old object. A term that admitted
    every UPDATE would pass every row and every run. So it is held to its form:
    `existingViolation` must be exactly `compliant` read off oldObject, negated,
    behind the UPDATE guard, and the base validation must be the two OR'd.
    """
    spec = doc.get("spec") or {}
    variables = {
        v.get("name"): v.get("expression")
        for v in spec.get("variables") or []
        if isinstance(v, dict)
    }
    problems: list[str] = []
    compliant = variables.get("compliant")
    existing = variables.get("existingViolation")
    if compliant is None or existing is None:
        return [
            "declares no `compliant` and `existingViolation` variables to derive "
            "the existing-violation term from"
        ]
    want = _normalise(
        "oldObject != null && has(oldObject.kind) && !("
        + OBJECT_REF.sub("oldObject.", str(compliant))
        + ")"
    )
    if _normalise(existing) != want:
        problems.append(
            f"existingViolation is not `compliant` read off oldObject and "
            f"negated behind the UPDATE guard — want `{want}`"
        )
    validations = spec.get("validations") or []
    if validations and _normalise(validations[0].get("expression", "")) != GRANDFATHERED:
        problems.append(f"the base validation is not `{GRANDFATHERED}`")
    return problems


def check_exclusion_parity() -> tuple[bool, set[str], set[str]]:
    """Assert every exclusion-bearing policy shares one identical namespace set.

    Returns (ok, excluded_namespaces, validation_keys). The two extra returns are
    what the functional half checks itself against: the namespace set is the
    coverage baseline, and the keys (`policy/<validation index>`) are the set the
    canary must trip in full — read off the policies rather than restated here,
    so adding a validation without extending the canary fails instead of quietly
    going unexercised.

    A policy must hold exactly one validation. A ValidatingPolicy reports only the
    first that fails, so the canary could never reach a second, and the key for
    it would be one no run can report: the gate would fail on every run, which is
    the right outcome but the wrong diagnostic, so it is named here instead.
    """
    print("── Exclusion-list parity ──────────────────────────────────────────")
    lists: dict[str, list[str]] = {}
    keys: set[str] = set()
    ok = True
    for group, fname in EXCLUSION_POLICIES:
        doc = gatelib.read_yaml(POLICY_DIR / group / "base" / fname)
        name = (doc.get("metadata") or {}).get("name", fname)
        if doc.get("kind") != "ValidatingPolicy":
            ok = False
            print(f"  FAIL  {group}/{fname} is a {doc.get('kind')}, not a ValidatingPolicy")
            continue
        names, problems = exclusion_of(doc)
        for problem in problems:
            ok = False
            print(f"  FAIL  {name}: {problem}")
        validations = (doc.get("spec") or {}).get("validations") or []
        if len(validations) != 1:
            ok = False
            print(
                f"  FAIL  {name} holds {len(validations)} validations, not one — a "
                f"ValidatingPolicy reports only the first that fails"
            )
        keys.update(f"{name}/{i}" for i in range(len(validations)))
        for problem in existing_violation_problems(doc):
            ok = False
            print(f"  FAIL  {name}: {problem}")
        if names is not None:
            lists[name] = names

    if not lists:
        print("  FAIL  no policy carries a readable exclusion list")
        print()
        return False, set(), keys
    baseline_key, baseline = next(iter(lists.items()))
    for key, ns in lists.items():
        if ns != baseline:
            ok = False
            missing = sorted(set(baseline) - set(ns))
            extra = sorted(set(ns) - set(baseline))
            print(f"  MISMATCH {key} vs {baseline_key}:")
            if missing:
                print(f"    missing: {missing}")
            if extra:
                print(f"    extra:   {extra}")
    if ok:
        print(f"  ok    {len(lists)} policies share one {len(baseline)}-namespace exclusion set")
    else:
        print(f"  FAIL  exclusion lists diverge — reconcile all {len(EXCLUSION_POLICIES)} policies")
    print()
    return ok, set(baseline), keys


def listed_policies() -> set[str]:
    """The names of the policies EXCLUSION_POLICIES lists."""
    return {
        gatelib.read_yaml(POLICY_DIR / group / "base" / fname)["metadata"]["name"]
        for group, fname in EXCLUSION_POLICIES
    }


def check_validation_actions(mode: str, policy_files: list[str]) -> bool:
    """Every ValidatingPolicy an overlay renders is set up for that tier.

    `kyverno apply` reports a violation as `fail` whether the policy would Audit
    or Deny it, and it evaluates as a background scan, so the run cannot prove
    the overlays differ or that admission evaluates at all. This does, on the
    rendered objects: the tier's validationActions, failurePolicy Fail (an
    Ignore lets a request through whenever Kyverno cannot answer), admission
    evaluation not switched off (which turns the Deny tier into nothing while
    every run still reports the canary), and the tier's validation expression.
    It also refuses an overlay that rendered fewer ValidatingPolicies than the
    exclusion-bearing set, which would satisfy the comparison vacuously, one the
    set does not list, which nothing else here reads, and one on pods that does
    not judge the controllers it should.
    """
    want = EXPECTED_ACTIONS[mode]
    want_expression = EXPECTED_EXPRESSION[mode]
    listed = listed_policies()
    seen = 0
    ok = True
    for path in policy_files:
        for doc in yaml.safe_load_all(pathlib.Path(path).read_text()):
            if not isinstance(doc, dict) or doc.get("kind") != "ValidatingPolicy":
                continue
            seen += 1
            name = doc["metadata"]["name"]
            spec = doc.get("spec") or {}
            if name not in listed:
                ok = False
                print(
                    f"  FAIL  {mode}: {name} is not in EXCLUSION_POLICIES, so nothing read its "
                    f"exclusion list or held the canary to breaking it"
                )
            controllers = ((spec.get("autogen") or {}).get("podControllers") or {}).get(
                "controllers"
            )
            if "pods" in matched_resources(doc) and sorted(controllers or []) != JUDGED_CONTROLLERS:
                ok = False
                print(
                    f"  FAIL  {mode}: {name} matches pods and names the controllers {controllers}, "
                    f"want {JUDGED_CONTROLLERS} (none named is Kyverno's default, ReplicaSets "
                    f"among them)"
                )
            got = spec.get("validationActions")
            if got != want:
                ok = False
                print(f"  FAIL  {mode}: {name} has validationActions {got}, want {want}")
            if spec.get("failurePolicy") != "Fail":
                ok = False
                print(
                    f"  FAIL  {mode}: {name} has failurePolicy "
                    f"{spec.get('failurePolicy')}, want Fail"
                )
            admission = (spec.get("evaluation") or {}).get("admission") or {}
            if admission.get("enabled") is False:
                ok = False
                print(
                    f"  FAIL  {mode}: {name} sets evaluation.admission.enabled false, "
                    f"so it evaluates nothing at admission"
                )
            expressions = [
                _normalise(v.get("expression", "")) for v in spec.get("validations") or []
            ]
            if expressions != [want_expression]:
                ok = False
                print(f"  FAIL  {mode}: {name} validates {expressions}, want ['{want_expression}']")
    if seen < len(EXCLUSION_POLICIES):
        print(
            f"  FAIL  {mode}: rendered {seen} ValidatingPolicies, expected at least "
            f"{len(EXCLUSION_POLICIES)}"
        )
        return False
    if ok:
        print(
            f"  ok    {mode}: all {seen} ValidatingPolicies set validationActions {want}, "
            f"failurePolicy Fail, admission on, validating `{want_expression}`"
        )
    return ok


def _prepare(rendered: str, namespace: str, landed: set[str]) -> str:
    """`prepare_docs`, written back as the one YAML stream kyverno reads."""
    docs = prepare_docs(rendered, namespace, landed)
    return "\n---\n".join(yaml.safe_dump(d, sort_keys=False) for d in docs)


def prepare_docs(
    rendered: str, namespace: str, landed: set[str], kinds: Set[str] = WORKLOAD_KINDS
) -> list[dict]:
    """Normalise a chart/kustomize render into the manifest set ArgoCD actually
    syncs, evaluated in the right namespace:

      * drop Helm ``test`` hooks — ArgoCD skips them, so they never hit admission
        (a chart's test Pod is not a deployed workload);
      * backfill metadata.namespace on workload kinds the chart left unqualified,
        so the Kyverno namespace exclusion matches (helm -n stamps most, not all);
        an explicit namespace the chart sets is left untouched.

    The workload kinds are `kinds`: WORKLOAD_KINDS, the ones Kyverno's policies
    match, unless a caller judging something else names its own. Every
    namespace a workload kind actually lands in is recorded into `landed`,
    which is what the coverage check compares against the exclusion list. It is
    collected here rather than from the ApplicationSet destination because a chart
    is free to place a workload somewhere other than the release namespace, and
    the coverage claim is about where pods END UP.
    """
    docs = []
    for doc in yaml.safe_load_all(rendered):
        # Skip anything that is not a Kubernetes object. A kind-less mapping
        # written back makes kyverno reject the whole resource file ("Object
        # 'Kind' is missing"), and a run that evaluates nothing reports no addon
        # as denied.
        if not isinstance(doc, dict) or not doc.get("kind"):
            continue
        anns = (doc.get("metadata") or {}).get("annotations") or {}
        if "test" in str(anns.get("helm.sh/hook", "")):
            continue
        if doc.get("kind") in kinds:
            doc.setdefault("metadata", {}).setdefault("namespace", namespace)
            landed.add(doc["metadata"]["namespace"])
        docs.append(doc)
    return docs


def rendered_objects(text: str) -> list[dict]:
    """The objects of a render.

    Read with libyaml where PyYAML has it: Kyverno's render is megabytes of CRDs,
    and more than one check reads it in every environment."""
    loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    return [doc for doc in yaml.load_all(text, Loader=loader) if isinstance(doc, dict)]


def workloads(prepared: str) -> list[dict]:
    """The objects of a prepared render that the admission policies evaluate.

    Every rule under test matches a kind in WORKLOAD_KINDS, so nothing else
    changes a verdict. `kyverno apply` also loads every resource into an
    in-memory API server before evaluating, and that server refuses some objects
    a cluster accepts, so handing it the rest of a chart risks the run for no
    information.
    """
    return [d for d in rendered_objects(prepared) if d.get("kind") in WORKLOAD_KINDS]


def distinct_identities(docs: list[dict]) -> list[dict]:
    """One object per (apiVersion, kind, namespace, name), as an API server holds.

    `kyverno apply` loads every resource it is given into an in-memory API server
    and refuses the whole run on a second object with the same identity. The
    fleet renders each addon once per Enforce environment, so every workload a
    chart ships unchanged across them arrives twice.

    An exact repeat carries nothing new and is dropped. A repeat that DIFFERS is
    an environment's own variant of that object — a workload with other replicas
    or other values — and dropping it would leave that variant unevaluated, so it
    is kept under a name suffixed with its position. The policies here match on
    kind, namespace and labels, never on name, so the suffix changes what is
    reported and not what is decided.
    """
    kept: dict[tuple, list[dict]] = {}
    out: list[dict] = []
    for doc in docs:
        meta = doc.get("metadata") or {}
        key = (doc.get("apiVersion"), doc.get("kind"), meta.get("namespace"), meta.get("name"))
        variants = kept.setdefault(key, [])
        if any(v == doc for v in variants):
            continue
        if variants:
            doc = {**doc, "metadata": {**meta, "name": f"{meta.get('name')}--{len(variants) + 1}"}}
        variants.append(doc)
        out.append(doc)
    return out


@dataclasses.dataclass(frozen=True)
class Render:
    """One chart or kustomize root, rendered for one environment.

    `namespace` is the ArgoCD destination namespace the render syncs into.
    `what` names the render in a message, "loki@1.0.0 (staging)" or a kustomize
    root's path, and `owner` names what renders it in every environment,
    "loki@1.0.0" or the root the environments' overlays share: one Application
    on any one cluster.
    """

    what: str
    owner: str
    namespace: str
    text: str


def render_units(envs: Sequence[str]) -> list[Render] | None:
    """Render every addon into its destination namespace for each of `envs`, and
    every KUSTOMIZE_WORKLOADS root, the way ArgoCD syncs them.

    Returns one Render per render, or None, having said which, when one could not
    be completed: a fleet missing whatever came after the failure is not one any
    gate may judge. scripts/check-pod-security.py renders through this too, so
    the two gates judge one fleet."""
    units = [u for u in discover() if u.chart not in SKIP_CHARTS]
    renders: list[Render] = []

    for u in units:
        if not u.namespace:
            continue  # CRDs-only / no destination — nothing for the gate to check
        # Same discriminator as render-addons.py, and the same reason. A missing
        # directory meant "not deployed to this env" here too, so an appset
        # element pointing at nothing dropped silently out of the admission gate
        # as well — and neither gate backstopped the other, because both were
        # blind in exactly the same place.
        unit_dir = REPO_ROOT / u.path
        if not unit_dir.is_dir():
            print(
                f"  path '{u.path}' does not exist — the ApplicationSet element "
                f"points at nothing, so {u.chart} reaches this gate never"
            )
            return None
        base = unit_dir / "values.yaml"
        for env in envs:
            env_file = unit_dir / f"values-{env}.yaml"
            if not env_file.exists():
                continue  # addon not deployed to this env
            archive = gatelib.chart_archive_or_exit(u.source, u.chart, u.version)
            cmd = ["helm", "template", u.chart, str(archive), "-n", u.namespace]
            for name, value in u.params:
                cmd += ["--set", f"{name}={value}"]
            if base.exists():
                cmd += ["-f", str(base)]
            cmd += ["-f", str(env_file)]
            proc = _run(cmd)
            what = f"{u.chart}@{u.version} ({env})"
            if proc.returncode != 0:
                print(f"  helm render FAILED {what}:\n{proc.stderr.strip()}")
                return None
            renders.append(Render(what, f"{u.chart}@{u.version}", u.namespace, proc.stdout))

    for path, namespace, per_env in KUSTOMIZE_WORKLOADS:
        roots = [f"{path}/overlays/{e}" for e in envs] if per_env else [path]
        for root in roots:
            proc = _run(["kustomize", "build", "--enable-helm", str(REPO_ROOT / root)])
            if proc.returncode != 0:
                print(f"  kustomize build FAILED {root}:\n{proc.stderr.strip()}")
                return None
            renders.append(Render(root, path, namespace, proc.stdout))

    return renders


def render_fleet(dest: pathlib.Path) -> tuple[int, set[str]]:
    """Render every addon into its namespace under `dest`, plus the canary.

    Returns (unit count, namespaces a workload kind landed in); count is -1 on a
    render failure."""
    landed: set[str] = set()
    renders = render_units(ENFORCE_ENVS)
    if renders is None:
        return -1, landed
    fleet: list[dict] = []
    for r in renders:
        fleet += workloads(_prepare(r.text, r.namespace, landed))
    count = len(renders)

    (dest / "fleet.yaml").write_text(
        "\n---\n".join(yaml.safe_dump(d, sort_keys=False) for d in distinct_identities(fleet))
    )

    # The canary rides in with the fleet so it meets exactly the policy build the
    # fleet meets. Deliberately NOT recorded in `landed`: its namespace is
    # excluded from nothing by design, and the coverage check would read that as
    # an uncovered addon.
    (dest / "zz-policy-gate-canary.yaml").write_text(CANARY_MANIFEST)

    # Same reasoning, opposite verdict — the runtime pod must be ADMITTED. Also
    # not recorded in `landed`; see the comment on RUNTIME_POD_MANIFEST.
    (dest / "zz-policy-gate-runtime-pod.yaml").write_text(RUNTIME_POD_MANIFEST)
    (dest / "zz-policy-gate-replicaset.yaml").write_text(REPLICASET_MANIFEST)

    return count, landed


def check_boundary_policies(mode: str, policy_files: list[str]) -> bool:
    """Every ValidatingPolicy a boundary group renders refuses, on every tier.

    `kyverno test` reports a refusal as `fail` whether the policy would deny or
    only audit it, so what makes one a refusal is asserted on the rendered
    objects: validationActions [Deny], failurePolicy Fail (an Ignore lets a
    request through whenever Kyverno cannot answer) and admission evaluation not
    switched off. A rule over every resource must be scoped to the namespaced
    ones: a namespaceSelector never skips a cluster-scoped object, and the CLI
    gives one a namespace, so no suite row shows it refused. An overlay that
    renders no ValidatingPolicy is refused rather than passed vacuously.
    """
    refusing = 0
    problems = []
    for path in policy_files:
        for doc in yaml.safe_load_all(pathlib.Path(path).read_text()):
            if not isinstance(doc, dict) or doc.get("kind") != "ValidatingPolicy":
                continue
            refusing += 1
            name = doc["metadata"]["name"]
            spec = doc.get("spec") or {}
            if spec.get("validationActions") != ["Deny"]:
                problems.append(
                    f"{name} has validationActions {spec.get('validationActions')}, want ['Deny']"
                )
            if spec.get("failurePolicy") != "Fail":
                problems.append(f"{name} has failurePolicy {spec.get('failurePolicy')}, want Fail")
            if ((spec.get("evaluation") or {}).get("admission") or {}).get("enabled") is False:
                problems.append(f"{name} evaluates nothing at admission")
            problems += [
                f"{name} matches every resource with scope {rule.get('scope')}, want Namespaced"
                for rule in resource_rules(doc)
                if "*" in (rule.get("resources") or []) and rule.get("scope") != "Namespaced"
            ]
    if not refusing:
        problems.append("renders no ValidatingPolicy to hold")
    for problem in problems:
        print(f"  FAIL  {mode}: {problem}")
    if not problems:
        print(
            f"  ok    {mode}: all {refusing} boundary ValidatingPolicies deny, "
            f"failurePolicy Fail, admission on"
        )
    return not problems


def container_flags(rendered: str) -> Iterator[tuple[str, dict[str, str]]]:
    """Each container's workload in a render, and the flags its args set.

    The last of a repeated flag wins, as Go's flag package reads it."""
    for doc in workloads(rendered):
        pod = ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}
        for container in pod.get("containers") or []:
            args = [str(arg) for arg in container.get("args") or []]
            flags = dict(arg.lstrip("-").partition("=")[::2] for arg in args)
            yield f"{doc['kind']}/{doc['metadata']['name']}", flags


def exception_scope_problems(rendered: str) -> list[str]:
    """What is wrong with where a Kyverno render honours PolicyExceptions.

    A render in which no container carries the switch is a problem too: it is a
    chart that spells the flag some other way, not one that turned exceptions
    off, which renders the switch as false."""
    problems: list[str] = []
    switches = 0
    for workload, flags in container_flags(rendered):
        if "enablePolicyException" not in flags:
            continue
        switches += 1
        namespace = flags.get("exceptionNamespace", "")
        if flags["enablePolicyException"] != "false" and namespace in ("", "*"):
            problems.append(
                f"{workload} honours a PolicyException in every namespace "
                f"(--exceptionNamespace is {namespace or 'missing or empty'})"
            )
    if not switches:
        problems.append("no container carries --enablePolicyException, so nothing was checked")
    return problems


def resource_rules(doc: dict) -> list[dict]:
    return ((doc.get("spec") or {}).get("matchConstraints") or {}).get("resourceRules") or []


def matched_resources(doc: dict) -> set[str]:
    """The resources a policy's rules name, a subresource read as its resource."""
    return {
        str(resource).partition("/")[0]
        for rule in resource_rules(doc)
        for resource in rule.get("resources") or []
    }


def policy_reach() -> tuple[dict[str, set[str]], set[str]]:
    """What the policies match, and the namespaces they leave alone.

    Returns the resources each policy matches, and the namespaces every policy
    with a namespace exclusion list excludes. A policy without one selects a
    tenant's namespaces by their labels, or, as inject-adopt-lb-subnets does,
    every namespace."""
    matched: dict[str, set[str]] = {}
    excluded: list[set[str]] = []
    for path in sorted(POLICY_DIR.glob("*/base/*.yaml")):
        doc = gatelib.read_yaml(path)
        if not str(doc.get("kind")).endswith("Policy"):
            continue
        matched[doc["metadata"]["name"]] = matched_resources(doc)
        names, _ = exclusion_of(doc)
        if names is not None:
            excluded.append(set(names))
    return matched, set.intersection(*excluded) if excluded else set()


def filter_problems(rendered: str) -> list[str]:
    """What a Kyverno render's filters admit unread that a policy here judges.

    A filter is `[kind,namespace,name]`, each a glob. One confined to a namespace
    no policy reaches takes nothing from them. Any other is read by its kind
    alone: a name confines it to nothing, since whoever writes an object names
    it. A render with no filter to read is a problem too: it is a chart that
    spells the list some other way, not one that filters nothing."""
    entries = [
        entry
        for doc in rendered_objects(rendered)
        if doc.get("kind") == "ConfigMap"
        for entry in FILTER.findall(str((doc.get("data") or {}).get("resourceFilters")))
    ]
    if not entries:
        return ["no ConfigMap carries a resourceFilters list, so nothing was checked"]
    matched, unreached = policy_reach()
    problems: list[str] = []
    for entry in entries:
        kind, *scope = entry.split(",")
        if len(scope) != 2:
            problems.append(f"[{entry}] is not a kind, a namespace and a name")
        elif scope[0] in unreached:
            continue
        elif kind not in UNJUDGED:
            problems.append(
                f"[{entry}] admits {kind} with no policy read. Take it off the list "
                f"(config.resourceFiltersExclude), or add it to UNJUDGED if no policy judges one"
            )
        else:
            problems += [
                f"{policy} matches {UNJUDGED[kind]}, which [{entry}] admits with no policy read"
                for policy, resources in matched.items()
                if UNJUDGED[kind] in resources
            ]
    return problems


def bypass_problems(rendered: str) -> list[str]:
    """What else in a Kyverno render lets a write past the policies here.

    The ConfigMap read is the one that lists the filters: filter_problems reports
    a render without one."""
    problems = [
        f"the ConfigMap has {setting} {data.get(setting)}, want {want}"
        for doc in rendered_objects(rendered)
        if doc.get("kind") == "ConfigMap" and "resourceFilters" in (data := doc.get("data") or {})
        for setting, want in LETS_PAST.items()
        if data.get(setting) != want
    ]
    problems += [
        f"{workload} runs every policy at failurePolicy Ignore (--forceFailurePolicyIgnore)"
        for workload, flags in container_flags(rendered)
        if flags.get("forceFailurePolicyIgnore", "false") != "false"
    ]
    return problems


def _held_in_every_environment(title: str, problems_of: Callable[[str], list[str]]) -> bool:
    """Whether Kyverno's render is free of `problems_of` in every environment."""
    print(f"── {title} ──")
    units = [u for u in discover() if u.chart == "kyverno"]
    if not units:
        print("  FAIL  no ApplicationSet deploys the kyverno chart, so nothing was checked\n")
        return False
    ok = True
    for unit in units:
        for env in EXPECTED_ACTIONS:
            rendered, message, manifest = render_addons.template(unit, env)
            problems = problems_of(manifest) if rendered else [message]
            for problem in problems:
                print(f"  FAIL  {env}: {problem}")
            if problems:
                ok = False
            else:
                print(f"  OK    {env}")
    print()
    return ok


def check_exception_scope() -> bool:
    """Kyverno honours PolicyExceptions in one named namespace, in every environment."""
    return _held_in_every_environment("PolicyException namespace", exception_scope_problems)


def check_unread_writes() -> bool:
    """Kyverno admits nothing a policy here judges unread, in every environment."""
    return _held_in_every_environment(
        "Writes Kyverno admits unread",
        lambda rendered: filter_problems(rendered) + bypass_problems(rendered),
    )


def build_policies(
    mode: str, dest: pathlib.Path, groups: Sequence[str] = POLICY_GROUPS
) -> list[str]:
    """kustomize-build each of `groups`' overlay for `mode`; return file paths.
    mode is an overlay name: 'development' (Audit), 'staging' or 'production'
    (Deny)."""
    files = []
    for group in groups:
        overlay = POLICY_DIR / group / "overlays" / mode
        proc = _run(["kustomize", "build", str(overlay)])
        if proc.returncode != 0:
            print(f"  kustomize build FAILED {overlay}:\n{proc.stderr.strip()}")
            sys.exit(2)
        out = dest / f"{group}-{mode}.yaml"
        out.write_text(proc.stdout)
        files.append(str(out))
    return files


def kyverno_apply(
    policies: list[str], resources: pathlib.Path
) -> tuple[dict | None, subprocess.CompletedProcess]:
    """Run kyverno and return its parsed policy report.

    The exit code is deliberately NOT the verdict — the canary makes it
    permanently non-zero — so the report is requested as JSON and read per
    resource. A report that will not parse returns None, which every caller
    treats as a failure rather than as an empty result set.
    """
    cmd = [
        "kyverno",
        "apply",
        *policies,
        "--resource",
        str(resources),
        "--policy-report",
        "--output-format",
        "json",
    ]
    proc = _run(cmd)
    return report_json(proc.stdout), proc


def report_json(stdout: str) -> dict | None:
    """The JSON report out of `kyverno apply` stdout, or None if there is none.

    The CLI can print notices to stdout ahead of the report, so the report starts
    at the first line that opens a JSON object. Anything after the object is ignored; anything that
    does not decode to an object is no report.
    """
    lines = stdout.splitlines(keepends=True)
    for i, line in enumerate(lines):
        if line.startswith("{"):
            rest = "".join(lines[i:])
            try:
                doc, _ = json.JSONDecoder().raw_decode(rest)
            except json.JSONDecodeError:
                return None
            return doc if isinstance(doc, dict) else None
    return None


def _rule_key(result: dict) -> str:
    """`policy/<validation index>` for a report entry.

    A ValidatingPolicy result names no rule (every one reads `validation`); which
    validation failed is in its `cel.validationIndex` property, and an autogen
    controller variant reports under the policy's own name. This is the key
    check_exclusion_parity derives from each policy's validations. A result with
    no index keys as `policy/?`, which matches no expected key.
    """
    index = (result.get("properties") or {}).get("cel.validationIndex", "?")
    return f"{result.get('policy', '')}/{index}"


def _is_canary(result: dict) -> bool:
    return any(
        r.get("namespace") == CANARY_NAMESPACE and r.get("name") == CANARY_NAME
        for r in result.get("resources", [])
    )


def _is_runtime_pod(result: dict) -> bool:
    return any(
        r.get("namespace") == RUNTIME_POD_NAMESPACE and r.get("name") == RUNTIME_POD_NAME
        for r in result.get("resources", [])
    )


def judge_runtime_pod(results: list[dict]) -> bool:
    """The runtime pod must be admitted, AND must have been evaluated.

    One assertion would not do. "No rule denied it" and "no rule ever saw it"
    produce the same empty result set, and the second is the failure this whole
    check exists to catch — a pod the gate never rendered cannot be denied here
    no matter how badly it would fare on a real cluster.

    So the verdict is two-sided: at least one rule must report `pass` on it,
    which can only happen if it was loaded and matched, and no rule may report
    fail/warn/error. Reverting a probe policy to match `Pod` trips the second;
    dropping the pod from the render trips the first.
    """
    hits = [r for r in results if _is_runtime_pod(r)]
    passes = [r for r in hits if r.get("result") == "pass"]
    denials = [r for r in hits if r.get("result") in ("fail", "warn", "error")]

    if not passes:
        print(
            "  FAIL  the runtime pod was evaluated by NO rule — it was not rendered, or no policy"
        )
        print(
            "        matches a bare Pod any more. An unevaluated pod cannot be "
            "denied here, which is"
        )
        print("        indistinguishable from being admitted.")
        return False
    if denials:
        print(
            f"  FAIL  the runtime pod was denied by {len(denials)} rule(s) — "
            f"an Argo workflow step pod"
        )
        print(
            "        would be rejected at admission on an Enforce cluster, and "
            "the eval tier could not run:"
        )
        for r in denials:
            print(f"          [{r.get('result')}] {r.get('policy')}/{r.get('rule')}")
        return False
    print(f"  ok    runtime pod admitted — evaluated by {len(passes)} rule(s), denied by none")
    return True


def _is_replica_set(result: dict) -> bool:
    return any(
        r.get("namespace") == CANARY_NAMESPACE and r.get("name") == REPLICASET_NAME
        for r in result.get("resources", [])
    )


def judge_replica_set(results: list[dict]) -> bool:
    """No validation may refuse the ReplicaSet, however little its pods comply."""
    denials = [
        r for r in results if _is_replica_set(r) and r.get("result") in ("fail", "warn", "error")
    ]
    if denials:
        print(
            f"  FAIL  a ReplicaSet was refused by {len(denials)} validation(s) — the rollout of a "
            f"Deployment that predates Deny would stall:"
        )
        for r in denials:
            print(f"          [{r.get('result')}] {_rule_key(r)}")
        print(
            "        Leave ReplicaSets out of the policy's resourceRules, and out of "
            "spec.autogen.podControllers.controllers where it matches pods."
        )
        return False
    print("  ok    no validation refuses a Deployment's ReplicaSet")
    return True


def judge(
    label: str,
    report: dict | None,
    proc: subprocess.CompletedProcess,
    expected_rules: set[str],
    canary_result: str = "fail",
) -> bool:
    """Verdict for one kyverno run, read out of the report rather than the exit code.

    Two independent things have to hold, and they fail for opposite reasons:

      * every expected rule reported the canary at `canary_result` — otherwise the
        run evaluated less than it claims to, and a silent no-op would otherwise
        read as a clean pass;
      * nothing OTHER than the canary was flagged — that is the original question,
        an addon that would be denied at admission on a vended enforce cluster.
    """
    print(f"── {label} ──")
    if report is None:
        # Kyverno emits NOTHING on stdout and exits 0 when its rules matched no
        # resource — the exact shape of the defect this canary exists to catch,
        # and indistinguishable from success to any exit-code check. Name it as
        # what it is rather than as a JSON problem.
        if not proc.stdout.strip() and proc.returncode == 0:
            print(
                "  FAIL  kyverno matched NO resource and reported nothing (exit 0, empty report)."
            )
            print(
                "        The canary should have been evaluated. Either it was not rendered, or the"
            )
            print("        policy build produced no rules, or the resources failed to load.")
        else:
            print(f"  FAIL  kyverno produced no parseable report (exit {proc.returncode}):")
            print((proc.stderr or proc.stdout).strip()[:2000])
        print()
        return False

    results = report.get("results") or []
    summary = report.get("summary") or {}
    print(f"  {', '.join(f'{k}: {v}' for k, v in summary.items())}")

    canary_hits = {
        _rule_key(r) for r in results if _is_canary(r) and r.get("result") == canary_result
    }
    # The runtime pod and the ReplicaSet are judged separately and more precisely,
    # so neither is also counted as a foreign addon — its verdict names what
    # actually broke.
    foreign = [
        r
        for r in results
        if not _is_canary(r)
        and not _is_runtime_pod(r)
        and not _is_replica_set(r)
        and r.get("result") in ("fail", "warn", "error")
    ]

    ok = True
    unexercised = sorted(expected_rules - canary_hits)
    if unexercised:
        ok = False
        print(
            f"  FAIL  the canary was not {canary_result}ed by {len(unexercised)} "
            f"of {len(expected_rules)} validations — this run did not evaluate them:"
        )
        for key in unexercised:
            print(f"          {key}")
        print(
            "        Either the policy build produced no such validation, the "
            "resources failed to load,"
        )
        print(
            "        or a new validation matches kinds the canary does not carry — "
            "extend the canary."
        )
    else:
        print(
            f"  ok    canary {canary_result}ed by all {len(expected_rules)} validations "
            f"— the run evaluated every one"
        )

    if foreign:
        ok = False
        print(f"  FAIL  {len(foreign)} non-canary result(s) — these are real addon workloads:")
        for r in foreign[:20]:
            res = (r.get("resources") or [{}])[0]
            print(
                f"          [{r.get('result')}] {r.get('policy')}/{r.get('rule')} "
                f"{res.get('kind')} {res.get('namespace')}/{res.get('name')}"
            )
        if len(foreign) > 20:
            print(f"          … and {len(foreign) - 20} more")
    else:
        print("  ok    no addon flagged")

    if not judge_runtime_pod(results):
        ok = False
    if not judge_replica_set(results):
        ok = False
    print()
    return ok


def check_namespace_coverage(landed: set[str], excluded: set[str]) -> bool:
    """Assert every namespace the fleet lands a workload in is excluded.

    The exclusion list is what makes the fleet admissible at all, and it is
    hand-maintained. A new addon in a new namespace is a workload the policies
    WILL evaluate on a vended cluster — which the canary run alone would not
    report unless that workload also happened to violate a rule. This names it
    directly, so "uncovered" and "compliant" stop being the same signal.
    """
    print("── Exclusion coverage ──")
    uncovered = sorted(landed - excluded)
    if uncovered:
        print(
            f"  FAIL  {len(uncovered)} namespace(s) receive fleet workloads but "
            f"are on no exclusion list:"
        )
        for ns in uncovered:
            print(f"          {ns}")
        print(
            f"        Add them to all {len(EXCLUSION_POLICIES)} policies, or confirm the "
            "workload is meant to comply."
        )
        print()
        return False
    print(f"  ok    all {len(landed)} namespaces receiving fleet workloads are excluded")
    print()
    return True


def main() -> int:
    gatelib.require("helm", "kyverno")
    parity_ok, excluded, expected_rules = check_exclusion_parity()

    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = pathlib.Path(tmp)
        resources = tmpdir / "rendered"
        resources.mkdir()

        print("── Rendering addon fleet ──────────────────────────────────────────")
        count, landed = render_fleet(resources)
        if count < 0:
            return 1
        print(f"  rendered {count} addon×env manifests into their namespaces, plus the canary\n")
        # A constant, not a derivation. Bounding the render by the discovered
        # units was written first and is circular: discover() reads the same
        # ApplicationSets the render does, so a discovery that matched almost
        # nothing lowers the bound by exactly as much as it lowers the count and
        # the comparison holds. Nothing else in the tree enumerates the fleet.
        #
        # The canary and the runtime pod keep every rule-coverage assertion green
        # regardless of how much fleet was rendered, so without a floor here a run
        # over almost no fleet is indistinguishable from a clean one.
        if count < MIN_RENDERED:
            print(
                f"  FAIL  {count} manifest(s) rendered, below the floor of "
                f"{MIN_RENDERED}. The policies were evaluated against a fleet "
                f"this catalog does not have, and 'no addon flagged' is a "
                f"statement about that fleet rather than this one.\n"
            )
            return gatelib.CANNOT_RUN

        coverage_ok = check_namespace_coverage(landed, excluded)

        # The tier split, read off the rendered overlays (see
        # check_validation_actions for why the runs below cannot show it).
        print("── validationActions per overlay ──")
        built = {mode: build_policies(mode, tmpdir) for mode in EXPECTED_ACTIONS}
        # Every overlay is checked and reported before the verdict is taken, so
        # one wrong tier does not hide another.
        actions = {mode: check_validation_actions(mode, files) for mode, files in built.items()}
        actions_ok = all(actions.values())
        print()

        # The boundary groups deny on every tier (see check_boundary_policies).
        print("── boundary policies per overlay ──")
        bounded = {
            mode: check_boundary_policies(mode, build_policies(mode, tmpdir, BOUNDARY_GROUPS))
            for mode in EXPECTED_ACTIONS
        }
        boundary_ok = all(bounded.values())
        print()

        exceptions_ok = check_exception_scope()
        unread_ok = check_unread_writes()

        # Deny (staging/production): the canary must be refused by every
        # validation, and nothing else may be.
        enforce_ok = judge(
            "Deny admission (production overlay)",
            *kyverno_apply(built["production"], resources),
            expected_rules=expected_rules,
        )

        # Audit (development): the SAME validations must match the canary.
        # `kyverno apply` reports it `fail` here too — the CLI's --audit-warn has
        # no effect on ValidatingPolicy — so what tells the tiers apart is the
        # validationActions check above. This run proves the Audit overlay still
        # matches: one that had stopped matching would report no canary result.
        audit_ok = judge(
            "Audit overlay (development)",
            *kyverno_apply(built["development"], resources),
            expected_rules=expected_rules,
        )

    held = (parity_ok, coverage_ok, actions_ok, boundary_ok, exceptions_ok, unread_ok)
    if all((*held, enforce_ok, audit_ok)):
        print("Policy-admission gate PASSED.")
        return 0
    print("Policy-admission gate FAILED.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
