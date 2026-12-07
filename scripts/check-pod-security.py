#!/usr/bin/env python3
"""Pod Security gate — every namespace this catalog creates enforces a Pod
Security level, every source of a namespace's labels writes the same ones, and
every pod the catalog lands there is admitted at that level.

WHY THIS EXISTS
    Pod Security Admission is the API server's own pod-security control. A
    namespace's pod-security.kubernetes.io/enforce label names a level of the
    Pod Security Standards, and the API server refuses every pod there that does
    not meet it. This catalog writes those labels onto the namespaces it creates,
    through each Application's managedNamespaceMetadata, so two things are
    decided in this repository: whether a vended cluster's pods are held to
    anything, and whether every addon can still start. A level a workload does
    not meet refuses its pods on every cluster and in every environment, and it
    surfaces as a ReplicaSet that cannot create pods, waves after the sync that
    caused it.

    Nothing else here sees either. The labels are a nested field of an
    ApplicationSet template, rendered per element by the ApplicationSet
    controller, and the schema gate sees a map of strings. The Kyverno gates
    judge Kyverno's policies, not the API server's.

WHAT IT CHECKS
    1. LABELS. Every ApplicationSet element's destination namespace, syncOptions
       and managedNamespaceMetadata are rendered as the controller renders them
       (scripts/podsecurity, `render`). Then:
         * an Application that creates a namespace (CreateNamespace=true and a
           destination namespace) writes the six Pod Security labels: enforce at
           a level, warn and audit at restricted, and each mode's -version at
           the one version the catalog pins;
         * kube-system, EKS's own namespace, is labelled by nothing;
         * an Application that does not create its namespace declares no
           managedNamespaceMetadata, which ArgoCD would ignore;
         * a namespace whose Namespace object the catalog ships is labelled
           there, and by no Application's managedNamespaceMetadata (WHY ONE
           OWNER, below);
         * every source of one namespace's labels writes the same labels.
    2. COVERAGE. Every namespace the fleet lands a pod-bearing workload in
       enforces a level, kube-system excepted. A kind is pod-bearing when the
       API server's PodSecurity admission plugin reads a pod template from it,
       and the plugin's own extractor says which kinds those are
       (scripts/podsecurity, `kinds`).
    3. ADMISSION. The fleet is rendered in every environment through the
       policy-admission gate's renderer, and every workload's pod template is
       evaluated at its namespace's enforce level and version
       (scripts/podsecurity, `evaluate`). The template is the one the plugin's
       extractor reads, and the checks are those of
       k8s.io/pod-security-admission at the version scripts/podsecurity/go.mod
       pins: the API server's own, not a re-implementation.
    4. RUNTIME PODS. RUNTIME_PODS lists the pods controllers create at runtime,
       which no render shows. A namespace the catalog labels must admit what its
       runtime pods need, and a runtime pod given as a manifest must be
       admitted at the level it is said to need.
    5. KUSTOMIZE ROOTS. Every kustomize root in the catalog is built, and one
       that renders a pod-bearing kind or a Namespace must be one the renderer
       above includes, so a new one cannot land pods this gate never sees.

WHY ONE OWNER
    ArgoCD applies every Application's objects with one field manager,
    argocd-controller (argo-cd v3.4.2, controller/sync.go). An Application that
    ships a namespace's Namespace object skips writing it through
    managedNamespaceMetadata (gitops-engine sync_context.go,
    autoCreateNamespace), and tracks that object by an annotation. Any other
    Application writing the same namespace's metadata applies it without that
    annotation, under the same manager, and so removes it on every sync. So a
    shipped Namespace carries its namespace's labels alone.

    Several Applications writing one namespace through managedNamespaceMetadata
    is safe as long as they write the same labels. Under one manager, a label
    one of them leaves out is removed when it syncs and restored when another
    does, so the labels are compared whole.

EXIT STATUS
    0 every check passed; 1 a finding; 2 the gate could not run (a render, the
    Go program, or a call it makes did not complete).
"""

from __future__ import annotations

import dataclasses
import importlib.util
import json
import pathlib
import re
import sys
import tempfile
from collections.abc import Iterable, Mapping, Sequence, Set
from typing import Any

import gatelib
import yaml

# The policy-admission gate's renderer, so both gates judge one fleet. The
# module file is hyphenated, so it is loaded by path.
_pa_path = pathlib.Path(__file__).resolve().parent / "check-policy-admission.py"
_spec = importlib.util.spec_from_file_location("check_policy_admission", _pa_path)
assert _spec and _spec.loader, f"{_pa_path} is not loadable as a module"
admission = importlib.util.module_from_spec(_spec)
sys.modules["check_policy_admission"] = admission  # dataclasses resolve annotations here
_spec.loader.exec_module(admission)

REPO_ROOT: pathlib.Path = admission.REPO_ROOT
APPSET_DIR = REPO_ROOT / "applicationsets"
PROGRAM_DIR = REPO_ROOT / "scripts" / "podsecurity"

# Pod Security applies in every environment: unlike the Kyverno tiers, nothing
# makes development Audit-only, so every environment's render is judged.
ENVIRONMENTS: list[str] = list(admission.render_addons.ENVIRONMENTS)

LABEL_PREFIX = "pod-security.kubernetes.io/"
MODES = ("enforce", "warn", "audit")
# Most permissive first: a level admits every pod a level after it admits.
LEVELS = ("privileged", "baseline", "restricted")
# What warn and audit name everywhere: the gap to the strictest level is
# reported on every namespace, whatever it enforces.
WARN_AUDIT_LEVEL = "restricted"
PSA_LABELS = tuple(f"{LABEL_PREFIX}{mode}{suffix}" for mode in MODES for suffix in ("", "-version"))

KUBE_SYSTEM = "kube-system"
CREATE_NAMESPACE = "CreateNamespace=true"

# A namespace's labels pin their version unless the namespace is listed here,
# with why this catalog cannot pin it. A missing -version label is read as the
# API server reads one, as "latest". An entry for a namespace nothing ships, or
# whose labels now pin their versions, fails the gate.
FLOATING_VERSION = {
    "eval-runner": (
        "The eks-agent-platform operator chart ships this Namespace with its Pod "
        "Security labels written into the template (templates/eval-runtime/"
        "namespace.yaml, chart 0.7.6): enforce, warn and audit at restricted, no "
        "-version labels, and no value that adds them. Pinning them is a change "
        "to that chart."
    ),
}
LATEST = "latest"
VERSION_LABELS = tuple(f"{LABEL_PREFIX}{mode}-version" for mode in MODES)

# A floor on the renders judged, for the reason the policy-admission gate keeps
# MIN_RENDERED: discovery and the render read the same ApplicationSets, so a
# discovery that found almost nothing would look like a clean run.
MIN_RENDERED = 60

# Seconds the Go program may take to build (a cold module cache downloads it)
# and to answer one request.
BUILD_TIMEOUT = 600
CALL_TIMEOUT = 300
KUSTOMIZE_TIMEOUT = 300


@dataclasses.dataclass(frozen=True)
class Application:
    """What one ApplicationSet element renders about its namespace."""

    where: str
    namespace: str
    creates: bool
    # None when the Application declares no managedNamespaceMetadata.
    labels: dict[str, str] | None
    annotations: dict[str, str]


@dataclasses.dataclass(frozen=True)
class Doc:
    """One object a render emits: `what` rendered it in which environment, and
    `owner` is the chart or kustomize root that renders it in every one."""

    what: str
    owner: str
    obj: dict


@dataclasses.dataclass(frozen=True)
class Manifest:
    """A Namespace object the catalog ships, as one environment's render emits it."""

    where: str
    owner: str
    name: str
    labels: dict[str, str]
    annotations: dict[str, str]


@dataclasses.dataclass(frozen=True)
class RuntimePod:
    """A pod a controller creates at runtime, which no render shows.

    `needs` is the least permissive level that admits it, and `why` says what in
    the pod needs it. `manifest`, when given, is the pod as its controller builds
    it, and is evaluated at `needs`. A namespace this catalog does not label is
    one whose level the catalog cannot know, so a pod there must be given and
    must meet restricted, which every level admits.
    """

    name: str
    namespace: str
    needs: str
    why: str
    manifest: str = ""


RUNTIME_PODS = (
    RuntimePod(
        name="trivy-operator's node-collector Jobs",
        namespace="trivy-system",
        needs="privileged",
        why=(
            "trivy-operator 0.38.1 runs a node-collector Job on every node for its "
            "infra assessment (operator.infraAssessmentScannerEnabled, on by "
            "default). The chart gives the Job hostPath volumes for the node's "
            "kubelet, etcd and systemd configuration (nodeCollector.volumes in the "
            "operator's ConfigMap), and baseline refuses hostPath volumes."
        ),
    ),
    RuntimePod(
        name="Velero's data mover pods",
        namespace="velero",
        needs="privileged",
        why=(
            "Velero 1.18.2 builds each data mover pod with every volume of the "
            "node-agent pod (pkg/exposer/image.go, getInheritedPodInfo), and "
            "node-agent mounts the node's pod and plugin directories through "
            "hostPath, which baseline refuses."
        ),
    ),
    RuntimePod(
        name="Argo Workflows step pods",
        namespace=admission.RUNTIME_POD_NAMESPACE,
        needs="restricted",
        why=(
            "Argo Workflows injects its init and wait containers into every step "
            "pod. The executor securityContext in "
            "addons/argo-platform/argo-workflows/values.yaml is what lets them meet "
            "restricted, and the eval-runner WorkflowTemplate sets the rest. The "
            "pod is the one the policy-admission gate admits, as Argo builds it."
        ),
        manifest=admission.RUNTIME_POD_MANIFEST,
    ),
)

# Runtime pods this catalog causes nowhere it labels, each with what keeps it so.
# Each is checked against the fleet render and every kustomize root.
NO_RUNTIME_PODS = {
    "Envoy Gateway's proxies": (
        "Envoy Gateway runs each Gateway's proxy in that Gateway's own namespace "
        "(GatewayNamespace, addons/ai-platform/envoy-gateway/values.yaml), and the "
        "catalog renders no Gateway: the eks-agent-platform operator writes each "
        "Platform's, into a namespace it creates."
    ),
    "cert-manager's ACME solver pods": (
        "cert-manager creates a solver pod only for an ACME HTTP-01 challenge, and "
        "no Issuer or ClusterIssuer in the catalog solves HTTP-01."
    ),
}


def _strings(value: Any) -> dict[str, str]:
    return {str(k): str(v) for k, v in (value or {}).items()}


# ── 1. What each ApplicationSet element renders ────────────────────────────


def render_requests() -> tuple[list[dict], list[str], list[str]]:
    """One `render` item per ApplicationSet element (or per template, for an
    ApplicationSet with no list generator), each element's display name, and
    findings for ApplicationSets this gate cannot render as the controller does.
    """
    items: list[dict] = []
    names: list[str] = []
    problems: list[str] = []
    for path in sorted(APPSET_DIR.rglob("*.yaml")):
        doc = yaml.safe_load(path.read_text())
        if not isinstance(doc, dict) or doc.get("kind") != "ApplicationSet":
            continue
        rel = path.relative_to(REPO_ROOT).as_posix()
        spec = doc.get("spec") or {}
        if spec.get("goTemplate") is not True:
            problems.append(
                f"{rel}: goTemplate is not on. This gate renders the template as the "
                "controller does with goTemplate, so it cannot read this one's "
                "namespace metadata."
            )
            continue
        tspec = (spec.get("template") or {}).get("spec") or {}
        sub: dict[str, Any] = {}
        dest = tspec.get("destination") or {}
        if "namespace" in dest:
            sub["destination"] = {"namespace": dest["namespace"]}
        sync = tspec.get("syncPolicy") or {}
        policy = {k: sync[k] for k in ("syncOptions", "managedNamespaceMetadata") if k in sync}
        if policy:
            sub["syncPolicy"] = policy
        elements = gatelib.list_elements(doc) or [{}]
        for i, element in enumerate(elements):
            label = (
                element.get("appName") or element.get("app") or (f"element {i}" if element else "")
            )
            names.append(f"{rel}: {label}" if label else rel)
            items.append(
                {
                    "id": str(len(items)),
                    "options": list(spec.get("goTemplateOptions") or []),
                    "params": element,
                    "spec": sub,
                    "patch": spec.get("templatePatch") or "",
                }
            )
    return items, names, problems


def applications(
    response: Mapping[str, Any], names: Sequence[str]
) -> tuple[list[Application], list[str]]:
    """The rendered elements, and a finding for each that did not render."""
    apps: list[Application] = []
    problems: list[str] = []
    for item in response.get("items") or []:
        where = names[int(item["id"])]
        if item.get("error"):
            problems.append(f"{where}: does not render: {item['error']}")
            continue
        spec = item.get("spec") or {}
        sync = spec.get("syncPolicy") or {}
        meta = sync.get("managedNamespaceMetadata")
        apps.append(
            Application(
                where=where,
                namespace=str((spec.get("destination") or {}).get("namespace") or ""),
                creates=CREATE_NAMESPACE in (sync.get("syncOptions") or []),
                labels=None if meta is None else _strings(meta.get("labels")),
                annotations=_strings((meta or {}).get("annotations")),
            )
        )
    return apps, problems


def label_problems(labels: Mapping[str, str], floating: bool = False) -> list[str]:
    """What is wrong with one source's Pod Security labels, or nothing.

    `floating` lets the three -version labels be absent together, for a
    namespace on FLOATING_VERSION. One of them present requires all three."""
    out: list[str] = []
    psa = {k: v for k, v in labels.items() if k.startswith(LABEL_PREFIX)}
    unpinned = floating and not any(k in psa for k in VERSION_LABELS)
    required = [k for k in PSA_LABELS if not (unpinned and k in VERSION_LABELS)]
    out += [f"no {key}" for key in required if key not in psa]
    out += [f"{key} is not a Pod Security label" for key in sorted(psa) if key not in PSA_LABELS]
    enforce = psa.get(f"{LABEL_PREFIX}enforce")
    if enforce is not None and enforce not in LEVELS:
        out.append(f"enforce is {enforce!r}, not one of {', '.join(LEVELS)}")
    for mode in ("warn", "audit"):
        value = psa.get(f"{LABEL_PREFIX}{mode}")
        if value is not None and value != WARN_AUDIT_LEVEL:
            out.append(
                f"{mode} is {value!r}; warn and audit are {WARN_AUDIT_LEVEL} on every namespace"
            )
    versions = {
        psa[f"{LABEL_PREFIX}{m}-version"] for m in MODES if f"{LABEL_PREFIX}{m}-version" in psa
    }
    if len(versions) > 1:
        out.append(f"the three -version labels differ: {', '.join(sorted(versions))}")
    return out


def judge_labels(
    apps: Sequence[Application], manifests: Sequence[Manifest]
) -> tuple[list[str], dict[str, tuple[str, str]]]:
    """Findings about the labels, and each labelled namespace's (enforce level,
    enforce version) from the sources that agree on it."""
    problems: list[str] = []
    # Each shipped namespace, by the owners that ship it.
    shipped: dict[str, dict[str, list[Manifest]]] = {}
    for m in manifests:
        shipped.setdefault(m.name, {}).setdefault(m.owner, []).append(m)

    # Every source of each namespace's labels, as (where, labels, annotations).
    sources: dict[str, list[tuple[str, dict[str, str], dict[str, str]]]] = {}

    for app in apps:
        if app.labels is not None and not app.creates:
            problems.append(
                f"{app.where}: declares managedNamespaceMetadata without {CREATE_NAMESPACE}, "
                "so ArgoCD writes none of it"
            )
            continue
        if not app.creates or not app.namespace:
            continue
        if app.namespace == KUBE_SYSTEM:
            if app.labels is not None:
                problems.append(
                    f"{app.where}: writes labels onto kube-system, EKS's own namespace, "
                    "which this catalog leaves as EKS leaves it"
                )
            continue
        if app.namespace in shipped:
            if app.labels is not None:
                shippers = ", ".join(sorted(shipped[app.namespace]))
                problems.append(
                    f"{app.where}: writes {app.namespace}'s metadata, whose Namespace the "
                    f"catalog ships ({shippers}). ArgoCD applies both under one field "
                    "manager, so each such sync strips the annotation that ties that "
                    "Namespace to its Application; set the labels there only"
                )
            continue
        if app.labels is None:
            problems.append(f"{app.where}: creates {app.namespace} with no Pod Security labels")
            continue
        sources.setdefault(app.namespace, []).append((app.where, app.labels, app.annotations))

    for name, owners in sorted(shipped.items()):
        if name == KUBE_SYSTEM:
            problems += [f"{owner}: ships kube-system, EKS's own namespace" for owner in owners]
            continue
        if len(owners) > 1:
            problems.append(
                f"{name}: its Namespace is shipped by {len(owners)} owners "
                f"({', '.join(sorted(owners))}), and ArgoCD ties it to one Application"
            )
        for owner, copies in sorted(owners.items()):
            first = copies[0]
            for m in copies[1:]:
                if (m.labels, m.annotations) != (first.labels, first.annotations):
                    problems.append(
                        f"{name}: {m.where} ships it with {m.labels} {m.annotations}, and "
                        f"{first.where} with {first.labels} {first.annotations}; a "
                        "namespace's level is the same in every environment"
                    )
            sources.setdefault(name, []).append((owner, first.labels, first.annotations))

    levels: dict[str, tuple[str, str]] = {}
    for name, found in sorted(sources.items()):
        first_where, first_labels, first_notes = found[0]
        for where, labels, notes in found[1:]:
            if (labels, notes) != (first_labels, first_notes):
                problems.append(
                    f"{name}: {where} writes {labels} {notes}, and {first_where} "
                    f"writes {first_labels} {first_notes}. Under ArgoCD's one field "
                    "manager each sync removes what the other set"
                )
        bad = label_problems(first_labels, floating=name in FLOATING_VERSION)
        problems += [f"{name} ({first_where}): {p}" for p in bad]
        if not bad:
            levels[name] = (
                first_labels[f"{LABEL_PREFIX}enforce"],
                first_labels.get(f"{LABEL_PREFIX}enforce-version", LATEST),
            )

    for name in sorted(FLOATING_VERSION):
        if name not in sources:
            problems.append(f"{name}: on FLOATING_VERSION, and nothing in the catalog ships it")
        elif levels.get(name, ("", ""))[1] != LATEST:
            problems.append(
                f"{name}: on FLOATING_VERSION, and its labels pin a version now; "
                "remove the entry so the pin is held like every other"
            )

    versions = {v for _, v in levels.values() if v != LATEST}
    if len(versions) > 1:
        problems.append(
            f"the namespaces pin {len(versions)} versions ({', '.join(sorted(versions))}); "
            "the catalog moves every namespace to a new version at once"
        )
    return problems, levels


# ── 2-5. The fleet ─────────────────────────────────────────────────────────


def prepared(renders: Iterable[Any], template_kinds: Set[str]) -> tuple[list[Doc], set[str]]:
    """Every object the renders emit, with each pod-bearing workload's namespace
    backfilled as ArgoCD would; and the namespaces those workloads land in."""
    landed: set[str] = set()
    docs: list[Doc] = []
    for r in renders:
        docs += [
            Doc(r.what, r.owner, d)
            for d in admission.prepare_docs(r.text, r.namespace, landed, template_kinds)
        ]
    return docs, landed


def namespace_manifests(docs: Iterable[Doc]) -> list[Manifest]:
    out = []
    for doc in docs:
        d = doc.obj
        if d.get("apiVersion") == "v1" and d.get("kind") == "Namespace":
            meta = d.get("metadata") or {}
            out.append(
                Manifest(
                    where=doc.what,
                    owner=doc.owner,
                    name=str(meta.get("name")),
                    labels=_strings(meta.get("labels")),
                    annotations=_strings(meta.get("annotations")),
                )
            )
    return out


def coverage_problems(landed: Iterable[str], levels: Mapping[str, tuple[str, str]]) -> list[str]:
    return [
        f"{ns}: the fleet lands workloads here, and nothing gives it a Pod Security level"
        for ns in sorted(landed)
        if ns != KUBE_SYSTEM and ns not in levels
    ]


def admits(level: str, needs: str) -> bool:
    """Whether a namespace enforcing `level` admits a pod that needs `needs`."""
    return LEVELS.index(level) <= LEVELS.index(needs)


def runtime_problems(levels: Mapping[str, tuple[str, str]]) -> tuple[list[str], list[RuntimePod]]:
    """Findings about RUNTIME_PODS, and the pods to evaluate at what they need."""
    problems: list[str] = []
    shown: list[RuntimePod] = []
    for pod in RUNTIME_PODS:
        if pod.needs not in LEVELS:
            problems.append(f"{pod.name}: needs {pod.needs!r}, not a Pod Security level")
            continue
        if pod.namespace in levels:
            level = levels[pod.namespace][0]
            if not admits(level, pod.needs):
                problems.append(
                    f"{pod.namespace} enforces {level}, and {pod.name} need {pod.needs}: {pod.why}"
                )
            if pod.needs != "privileged" and not pod.manifest:
                problems.append(
                    f"{pod.name}: said to need {pod.needs}, with no manifest to show it; "
                    "only privileged, which admits every pod, needs none"
                )
        elif not (pod.manifest and pod.needs == WARN_AUDIT_LEVEL):
            problems.append(
                f"{pod.name}: land in {pod.namespace}, which this catalog does not label, so "
                "its level is not one this gate can know. Give the pod and show it meets "
                f"{WARN_AUDIT_LEVEL}, which every level admits"
            )
        if pod.manifest:
            shown.append(pod)
    return problems, shown


def absent_runtime_problems(docs: Iterable[Doc]) -> list[str]:
    """Findings when the catalog renders what NO_RUNTIME_PODS says it does not."""
    problems: list[str] = []
    for doc in docs:
        what, d = doc.what, doc.obj
        kind = d.get("kind")
        # The API group, compared whole: "cert-manager.io" out of
        # "cert-manager.io/v1", and "" for the core group's "v1".
        group = str(d.get("apiVersion") or "").rpartition("/")[0]
        name = (d.get("metadata") or {}).get("name")
        if kind == "Gateway" and group == "gateway.networking.k8s.io":
            why = NO_RUNTIME_PODS["Envoy Gateway's proxies"]
            problems.append(
                f"{what}: renders Gateway {name}, and Envoy Gateway runs its proxy in "
                f"that Gateway's namespace. {why}"
            )
        if kind in ("Issuer", "ClusterIssuer") and group == "cert-manager.io":
            solvers = (((d.get("spec") or {}).get("acme") or {}).get("solvers")) or []
            if any(isinstance(s, dict) and "http01" in s for s in solvers):
                problems.append(
                    f"{what}: {kind} {name} solves HTTP-01, so cert-manager creates solver "
                    "pods. List them in RUNTIME_PODS with the namespace they land in"
                )
    return problems


def kustomize_roots() -> list[pathlib.Path]:
    """Every directory in the catalog holding a kustomization."""
    found: set[pathlib.Path] = set()
    for top in ("addons", "dashboards", "policies"):
        for k in (REPO_ROOT / top).rglob("kustomization.yaml"):
            found.add(k.parent)
    return sorted(found)


def covered_roots() -> set[str]:
    """The kustomize roots the shared renderer builds, and the bases under them."""
    out: set[str] = set()
    for path, _namespace, per_env in admission.KUSTOMIZE_WORKLOADS:
        out.add(path)
        if per_env:
            out.add(f"{path}/base")
            out |= {f"{path}/overlays/{env}" for env in ENVIRONMENTS}
    return out


def kustomize_problems(
    roots: Sequence[pathlib.Path], template_kinds: Set[str]
) -> tuple[list[str], list[Doc]]:
    """Builds every root; findings for one that renders a pod-bearing kind or a
    Namespace outside the shared renderer, and every object built, for the
    checks that read Gateways and Issuers."""
    covered = covered_roots()
    problems: list[str] = []
    docs: list[Doc] = []
    for root in roots:
        rel = root.relative_to(REPO_ROOT).as_posix()
        proc = gatelib.run(
            ["kustomize", "build", "--enable-helm", str(root)],
            timeout=KUSTOMIZE_TIMEOUT,
            what=f"kustomize build of {rel}",
        )
        if proc.returncode != 0:
            print(f"Cannot run: kustomize could not build {rel}:\n{proc.stderr.strip()}")
            sys.exit(gatelib.CANNOT_RUN)
        built = [d for d in yaml.safe_load_all(proc.stdout) if isinstance(d, dict)]
        docs += [Doc(rel, rel, d) for d in built]
        if rel in covered:
            continue
        kinds = sorted(
            {str(d.get("kind")) for d in built if d.get("kind") in template_kinds | {"Namespace"}}
        )
        if kinds:
            problems.append(
                f"{rel}: renders {', '.join(kinds)}, which the fleet render never "
                "builds. Add it to KUSTOMIZE_WORKLOADS in scripts/check-policy-admission.py"
            )
    return problems, docs


# ── The Go program ─────────────────────────────────────────────────────────


def build_program(dest: pathlib.Path) -> pathlib.Path:
    binary = dest / "podsecurity"
    proc = gatelib.run(
        ["go", "build", "-o", str(binary), "."],
        timeout=BUILD_TIMEOUT,
        what="go build of scripts/podsecurity",
        cwd=PROGRAM_DIR,
    )
    if proc.returncode != 0:
        print(f"Cannot run: scripts/podsecurity does not build:\n{proc.stderr.strip()}")
        sys.exit(gatelib.CANNOT_RUN)
    return binary


def call(binary: pathlib.Path, command: str, request: Mapping[str, Any]) -> dict:
    proc = gatelib.run(
        [str(binary), command],
        timeout=CALL_TIMEOUT,
        what=f"podsecurity {command}",
        # default=str: YAML reads an unquoted timestamp as a datetime, and the
        # API server would have taken it as the string it was written as.
        input=json.dumps(request, default=str),
    )
    if proc.returncode != 0:
        print(f"Cannot run: podsecurity {command} exited {proc.returncode}:\n{proc.stderr.strip()}")
        sys.exit(gatelib.CANNOT_RUN)
    try:
        answer = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        print(f"Cannot run: podsecurity {command} answered with no JSON: {exc}")
        sys.exit(gatelib.CANNOT_RUN)
    if not isinstance(answer, dict):
        print(f"Cannot run: podsecurity {command} answered {type(answer).__name__}, not an object")
        sys.exit(gatelib.CANNOT_RUN)
    return answer


def pod_kinds(answer: Mapping[str, Any]) -> frozenset[str]:
    """The kinds `podsecurity kinds` names: those the API server's PodSecurity
    admission plugin reads a pod template from. An answer naming none would
    judge no pod at all, so it stops the gate rather than passing it."""
    named = answer.get("kinds")
    if not isinstance(named, list) or not named:
        print("Cannot run: podsecurity kinds named no kind, so no pod template would be judged")
        sys.exit(gatelib.CANNOT_RUN)
    kinds: set[str] = set()
    for entry in named:
        kind = entry.get("kind") if isinstance(entry, dict) else None
        if not isinstance(kind, str) or not kind:
            print(f"Cannot run: podsecurity kinds answered {entry!r}, which names no kind")
            sys.exit(gatelib.CANNOT_RUN)
        kinds.add(kind)
    return frozenset(kinds)


def library_problems(library: str, levels: Mapping[str, tuple[str, str]]) -> list[str]:
    """A pinned version newer than the checks that judged it."""
    lib = re.fullmatch(r"v0\.(\d+)\.\d+.*", library)
    if not lib:
        return [
            f"the evaluator names its library version {library!r}, which is not k8s.io's v0.N.M"
        ]
    problems = []
    for version in sorted({v for _, v in levels.values()}):
        pinned = re.fullmatch(r"v1\.(\d+)", version)
        if pinned and int(pinned[1]) > int(lib[1]):
            problems.append(
                f"the namespaces pin {version}, newer than the checks "
                f"k8s.io/pod-security-admission {library} runs; move scripts/podsecurity/go.mod first"
            )
    return problems


def subjects(
    docs: Iterable[Doc], levels: Mapping[str, tuple[str, str]], template_kinds: Set[str]
) -> tuple[list[dict], list[str]]:
    """One `evaluate` subject per distinct pod-bearing workload in a labelled
    namespace, and its display name."""
    out: list[dict] = []
    names: list[str] = []
    seen: set[str] = set()
    for doc in docs:
        what, d = doc.what, doc.obj
        if d.get("kind") not in template_kinds:
            continue
        meta = d.get("metadata") or {}
        ns = str(meta.get("namespace") or "")
        if ns not in levels:
            continue  # kube-system, or a namespace coverage already reports
        level, version = levels[ns]
        key = json.dumps([ns, level, version, d], sort_keys=True, default=str)
        if key in seen:
            continue
        seen.add(key)
        names.append(f"{d['kind']}/{meta.get('name')} in {ns} ({what}), at {level}:{version}")
        out.append({"id": str(len(out)), "level": level, "version": version, "object": d})
    return out, names


def verdict_problems(response: Mapping[str, Any], names: Sequence[str]) -> tuple[list[str], int]:
    """A finding per refused or unjudged subject, and how many were judged."""
    problems: list[str] = []
    results = response.get("results") or []
    for r in results:
        where = names[int(r["id"])]
        if r.get("error"):
            problems.append(f"{where}: not judged: {r['error']}")
        elif not r.get("allowed"):
            problems.append(f"{where}: refused: {r.get('forbidden')}")
    return problems, len(results)


def report(title: str, problems: Sequence[str]) -> bool:
    print(f"── {title} ──")
    for p in problems:
        print(f"  FAIL  {p}")
    if not problems:
        print("  ok")
    print()
    return not problems


def main() -> int:
    gatelib.require("go", "helm", "kustomize")

    # The fleet first: it is what an emptied or misread tree runs out of, and
    # the floor below refuses that before anything is built.
    print("── Rendering the fleet in every environment ──")
    renders = admission.render_units(ENVIRONMENTS)
    if renders is None:
        return gatelib.CANNOT_RUN
    print(f"  {len(renders)} renders across {', '.join(ENVIRONMENTS)}\n")
    if len(renders) < MIN_RENDERED:
        print(
            f"Cannot run: {len(renders)} renders, below the floor of {MIN_RENDERED}. "
            "A fleet this small is not this catalog's, and judging it would say nothing "
            "about this one."
        )
        return gatelib.CANNOT_RUN

    with tempfile.TemporaryDirectory() as tmp:
        binary = build_program(pathlib.Path(tmp))
        template_kinds = pod_kinds(call(binary, "kinds", {}))
        print("── The kinds the PodSecurity plugin reads a pod template from ──")
        print(f"  {', '.join(sorted(template_kinds))}\n")
        docs, landed = prepared(renders, template_kinds)
        roots = kustomize_roots()
        root_findings, root_docs = kustomize_problems(roots, template_kinds)
        items, names, unreadable = render_requests()
        apps, unrendered = applications(call(binary, "render", {"items": items}), names)

        label_findings, levels = judge_labels(apps, namespace_manifests(docs))
        runtime_findings, shown = runtime_problems(levels)
        # A runtime pod is judged at its namespace's version, or at the one the
        # catalog pins where the catalog does not label its namespace.
        pinned = min((v for _, v in levels.values() if v != LATEST), default=LATEST)

        evaluate, evaluate_names = subjects(docs, levels, template_kinds)
        for pod in shown:
            version = levels.get(pod.namespace, (pod.needs, pinned))[1]
            evaluate.append(
                {
                    "id": str(len(evaluate)),
                    "level": pod.needs,
                    "version": version,
                    "object": yaml.safe_load(pod.manifest),
                }
            )
            evaluate_names.append(f"{pod.name} in {pod.namespace}, at {pod.needs}:{version}")
        verdicts = call(binary, "evaluate", {"subjects": evaluate})
        admission_findings, judged = verdict_problems(verdicts, evaluate_names)
        library = str(verdicts.get("library"))

    ok = all(
        [
            report(
                "Labels: every namespace the catalog creates",
                unreadable + unrendered + label_findings,
            ),
            report(
                "Coverage: every namespace a workload lands in", coverage_problems(landed, levels)
            ),
            report(
                f"Admission: {judged} pod templates at their namespace's level "
                f"(k8s.io/pod-security-admission {library})",
                library_problems(library, levels) + admission_findings,
            ),
            report(
                "Runtime pods: what controllers create at runtime",
                runtime_findings + absent_runtime_problems(docs + root_docs),
            ),
            report(f"Kustomize roots: {len(roots)} built", root_findings),
        ]
    )
    for name, level in sorted(levels.items()):
        print(f"  {name:24s} enforces {level[0]}:{level[1]}")
    print()
    if ok:
        print(f"Pod Security gate PASSED over {len(levels)} namespaces and {judged} pod templates.")
        return 0
    print("Pod Security gate FAILED.")
    return 1


if __name__ == "__main__":
    sys.exit(main())
