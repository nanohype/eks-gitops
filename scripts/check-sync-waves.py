#!/usr/bin/env python3
"""Sync-wave gate — assert the documented order in which the applied
ApplicationSets create their Applications, and that every Application that
renders another Application's custom resources can wait for their CRDs.

WHAT A SYNC WAVE ORDERS
    landing-zone's app-of-apps applies every ApplicationSet here at its sync
    wave, and Argo CD moves to the next wave once every resource in the current
    one is Healthy. An ApplicationSet is Healthy once it has generated its
    Applications, not once they have synced. So a wave orders when Applications
    are created. Each generated Application then syncs under its own automated
    policy, alongside all the others, and nothing makes it wait for another to
    finish: on a new cluster, an Application that renders a custom resource can
    sync before the Application that installs its CRD.

    What carries an Application across that race is its own sync policy (C
    below). SkipDryRunOnMissingResource=true lets the rest of its sync apply,
    where a dry run of the missing kind would otherwise fail all of it, and its
    retries give the provider time to install the CRD. Automated sync does not
    retry a revision whose last sync failed (Argo CD's auto_sync.md), so a
    consumer whose retries run out stays failed until the next commit.

Seven assertions:

  A. CATEGORY ORDERING. The primary addon categories are created in the
     documented sequence: bootstrap, networking, security, observability,
     operations, ai-platform, argo-platform, apps. Each category's wave is read
     from its primary ApplicationSet's own sync-wave annotation, and none may be
     lower than the wave of the category before it. Two categories may share a
     wave, and their Applications are then created together: operations and
     ai-platform both sit at 40.

  B. PER-APPLICATION BANDS. Every Application's wave sits inside its category's
     documented band (CLAUDE.md), so no single addon can be nudged into a
     conflicting slot. The one intentional cross-band Application — karpenter,
     which the catalog documents at wave 5 so it is created ahead of the
     workloads it provisions nodes for — is allow-listed explicitly.

  C. CRD CONSUMERS. CRD_PRECEDENCE records, for each CRD group, the
     ApplicationSet whose Application installs its CRDs and the ApplicationSets
     whose Applications render an object of one of its kinds. Every consumer is
     created after its provider (its ApplicationSet's wave is strictly greater,
     which is all a wave can order), carries SkipDryRunOnMissingResource=true,
     and retries without end on the backoff CONSUMER_RETRY states, since
     without end the cap is how often it tries. Every `*-crds.yaml`
     ApplicationSet must be a provider here, so a CRD Application cannot arrive
     without someone deciding who depends on it.

     A controller that merely WATCHES a CRD is not a consumer — it starts, finds
     no such kind, and retries. Conflating the two produces false conflicts; see
     the gateway-api entry, whose one consumer is the GatewayClass manifest and
     not the controllers that create Gateways at runtime.

  D. CHART LOCKS. A controller chart and the CRD-only chart its CRDs were split
     into are one release, so CHART_LOCKS holds each pair to one version.

  E. UNBOUNDED RETRIES. An ApplicationSet whose Applications retry without end
     sets `refresh: true`. Such an operation never finishes, and automated sync
     starts no new one while it runs. Without refresh, every attempt re-syncs
     the revision that failed, so the commit that fixes it is never tried. With
     it, each attempt syncs the newest revision (argo-cd v3.6.4,
     controller/appcontroller.go).

  F. WAVE TABLES. The README's and the architecture overview's sync-wave
     tables name every Application, as Argo CD names it, at the wave it syncs
     at, and nothing else, and a row for several waves runs from the first of
     its Applications' waves to the last.

  G. THE BANDS, RESTATED. Each document in BAND_STATEMENTS states each band and
     exception once, at the range BANDS and EXCEPTIONS give it, and names no
     other. The two that present them as the creation order put none after one
     created later, and the one that draws it draws an arrow from each node to
     the next and no other.

THE RECORD AGAINST THE RENDERS
    `--rendered` derives C's edges from what the fleet renders: every Helm unit
    scripts/render-addons.py discovers, in every environment, every in-tree
    Kustomize or directory source an ApplicationSet reads, the directory sources
    render-addons.py records as CRD owners, and the groups the record says a
    controller registers at runtime. An edge one of the two has and the other
    lacks fails, so a chart bump that starts rendering, say, a ServiceMonitor
    cannot reach a cluster without the protections above.

    Every kind the fleet renders must also be one the API server will serve:
    built in, or defined by a CRD an Application installs or the record says a
    controller registers. scripts/builtinkinds names the built-in kinds from the
    API server's own registration, at the version its go.mod pins. A custom
    resource nothing installs would otherwise sync into "no matches for kind" on
    every cluster, and no schema check catches it: kubeconform reads the CRDs
    catalog, not the cluster.

    Every PriorityClass a rendered pod names must be one the API server creates
    itself, or be created by an ApplicationSet at a lower wave than the pod's
    own. The API server refuses to create a pod that names a class it does not
    have ("no PriorityClass with name ... was found"), and the pod's controller
    can only retry, so on a new cluster the class has to come first. A pod spec
    is any mapping with a list of containers, which is what the API requires of
    one, so a custom resource that embeds one is read as well. A class that a
    controller reads from its own configuration when it starts a pod, as Trivy's
    scan Jobs and Velero's maintenance Jobs do, is in no render, so this check
    does not read it.

    This half needs the chart cache, helm, kustomize and Go, so CI runs it in the
    helm-render job; the rest of this gate is offline.
"""

from __future__ import annotations

import argparse
import importlib.util
import itertools
import json
import math
import pathlib
import re
import sys
import tempfile
from collections.abc import Iterable, Iterator, Mapping, Set
from dataclasses import dataclass, field
from types import ModuleType
from typing import Any, NamedTuple, NoReturn

import gatelib
import yaml

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
APPSET_DIR = REPO_ROOT / "applicationsets"
WAVE_ANNOTATION = "argocd.argoproj.io/sync-wave"

# The documented category sequence and the primary ApplicationSet that anchors
# each category's wave (auxiliary appsets — the operator at 21, the agent CRs at
# 44 — deploy around it but do not set the category's anchor).
PRIMARY_ORDER = [
    ("bootstrap", "addons-bootstrap.yaml"),
    ("networking", "addons-networking.yaml"),
    ("security", "addons-security.yaml"),
    ("observability", "addons-observability.yaml"),
    ("operations", "addons-operations-helm.yaml"),
    ("ai-platform", "addons-ai-platform.yaml"),
    ("argo-platform", "addons-argo-platform.yaml"),
    ("apps", "dashboards.yaml"),
]

# Per-category wave bands (inclusive), from CLAUDE.md "Sync Waves".
BANDS = {
    # From -1: addons-bootstrap-kustomize creates the PriorityClasses that
    # bootstrap's own controllers name, so it is created ahead of them.
    "bootstrap": (-1, 2),
    "networking": (1, 1),
    "security": (10, 12),
    "policies": (20, 23),
    "observability": (29, 34),
    # CRD-only Applications, each placed immediately ahead of the first thing
    # that declares one of its kinds rather than inside a consumer's band.
    "workflow-crds": (13, 13),
    "gateway-crds": (30, 30),
    "operations": (40, 44),
    "ai-platform": (21, 44),
    "argo-platform": (50, 52),
    "apps": (50, 60),
    # Tenant boundary manifests, applied from the tenants GitOps repo rather
    # than from this catalog. They declare Platform/Tenant/BudgetPolicy and the
    # agent-plane CRs, so they need both the operator's CRDs (ai-platform, 21)
    # and a running operator to reconcile them — which is every other category.
    # Hence a band of its own at the end rather than a slot inside apps.
    "tenants": (100, 100),
}

# Documented cross-band exceptions: (category, addon, wave). karpenter is
# catalogued under operations but deploys at wave 5 — after the CNI, before
# security and workloads — so the autoscaler is created ahead of everything that
# follows.
EXCEPTIONS = {("operations", "karpenter", 5)}

# ApplicationSets whose category is not derivable from an addons/<category>/ path.
FILE_CATEGORY = {
    "secret-stores.yaml": "bootstrap",
    "kyverno-policies.yaml": "policies",
    "gateway-api-crds.yaml": "gateway-crds",
    "argo-workflows-crds.yaml": "workflow-crds",
    "agent-platform.yaml": "ai-platform",
    "addons-agent-operator.yaml": "ai-platform",
    "dashboards.yaml": "apps",
    "portal-tenants.yaml": "tenants",
}

# ── C. CRD consumers ───────────────────────────────────────────────────────

SKIP_DRY_RUN = "SkipDryRunOnMissingResource=true"

# The retry every consumer carries: without end, 5s doubling to a 3m cap, with
# refresh. A provider slower than any budget, such as a chart pull from a slow
# registry or a controller's first start on a cold node, still arrives, and the
# consumer's next attempt after that succeeds. A bounded budget did not do
# this: ten retries came to 5 + 10 + 20 + 40 + 80 + 160 + 4 x 180 = 1035 seconds,
# and once they ran out the consumer stayed failed until the next commit, since
# automated sync does not retry a revision whose last sync failed. Refresh makes
# each attempt sync the newest revision (E below). The backoff is held with the
# limit: once the waits reach the cap, the cap is how often a consumer tries, so
# with none (maxDuration 0) the waits grow without bound, and a longer one keeps
# a consumer whose CRDs have arrived waiting up to that long.
CONSUMER_RETRY: dict[str, Any] = {
    "limit": -1,
    "refresh": True,
    "backoff": {"duration": "5s", "factor": 2, "maxDuration": "3m"},
}


@dataclass(frozen=True)
class CrdEdge:
    """A CRD group, the ApplicationSet whose Application installs its CRDs, and
    the ApplicationSets whose Applications render objects of its kinds, each
    with the evidence that put it there."""

    group: str
    provider: str
    consumers: Mapping[str, str] = field(default_factory=dict)
    # Why the provider's render holds none of these CRDs: a controller it runs
    # registers them when it starts.
    registered_at_runtime: str = ""
    # Why `consumers` is empty, which a record must say when it is.
    note: str = ""
    # For a CRD-only directory source split out of a controller's chart: the
    # chart pin it was read at, and the appVersion its CRDs must track.
    version_lock: Mapping[str, str] | None = None


# A controller that merely WATCHES a CRD is not a consumer: only a manifest
# Argo CD applies at sync time can be refused by an API server that has never
# heard of its kind. Envoy Gateway and the operator's ModelGateway controller
# create Gateway and HTTPRoute objects at runtime, which is why the operator
# reports phase=Pending rather than failing to sync.
#
# `--rendered` holds this record to the renders, so every edge here is one a
# render shows, except a consumer in UNRENDERED.
CRD_PRECEDENCE: list[CrdEdge] = [
    # The kyverno chart installs the policies.kyverno.io CRDs with its
    # controllers, so the provider is the security ApplicationSet.
    CrdEdge(
        "policies.kyverno.io",
        "addons-security.yaml",
        {
            "kyverno-policies.yaml": "policies/kyverno renders ValidatingPolicy, MutatingPolicy and "
            "ImageValidatingPolicy",
        },
    ),
    CrdEdge(
        "argoproj.io",
        "argo-workflows-crds.yaml",
        {"addons-agent-operator.yaml": "the operator chart renders a WorkflowTemplate"},
        # These CRDs are sourced from argoproj/argo-workflows at the tag of the
        # controller the chart installs, so the two must move together.
        # Splitting the CRDs out of the chart created that coupling; this is
        # what keeps it honest, because a Renovate bump to one and not the other
        # would leave the controller running against a different CRD generation
        # with nothing complaining.
        #
        # The controller's tag is the chart's appVersion, which no file in this
        # repository carries, and the offline half reads no registry. So the
        # pair is recorded: `chart_version` is the pin it was read at,
        # `app_version` what that chart's Chart.yaml declares. Moving the chart
        # pin fails here until the pair is re-read
        #     helm show chart argo-workflows --repo https://argoproj.github.io/argo-helm --version <pin>
        # and the CRD source moved to the new appVersion with it.
        version_lock={
            "appset": "addons-argo-workflows.yaml",
            "chart": "argo-workflows",
            "chart_version": "2.0.22",
            "app_version": "v4.1.7",
        },
    ),
    # The other Gateway API users are controllers, not consumers: gateway-helm
    # and ai-gateway-helm render no Gateway API object, the operator chart names
    # the group only in an RBAC rule, and Envoy Gateway and the ModelGateway
    # controller create Gateway and HTTPRoute at runtime. gateway-helm's bundled
    # copy of these CRDs is turned off (crds.enabled: false) so this
    # ApplicationSet is their only owner; render-addons.py fails a chart that
    # installs one.
    CrdEdge(
        "gateway.networking.k8s.io",
        "gateway-api-crds.yaml",
        {
            "addons-ai-platform-kustomize.yaml": "addons/ai-platform/gateway-classes renders the "
            "envoy-ai-gateway GatewayClass",
        },
    ),
    # prometheus-operator-crds, a bootstrap element.
    CrdEdge(
        "monitoring.coreos.com",
        "addons-bootstrap.yaml",
        {"addons-agent-operator.yaml": "the operator chart renders a ServiceMonitor"},
    ),
    # The cert-manager chart, a bootstrap element, installs its CRDs
    # (installCRDs: true).
    CrdEdge(
        "cert-manager.io",
        "addons-bootstrap.yaml",
        {
            "addons-networking.yaml": "aws-load-balancer-controller renders the Issuers and "
            "Certificate for its webhook (enableCertManager)",
            "addons-ai-platform.yaml": "ai-gateway-helm renders the Issuer and Certificate for "
            "its pod mutator (controller.mutatingWebhook.certManager.enable)",
        },
    ),
    # The external-secrets chart, a bootstrap element, installs its CRDs.
    CrdEdge(
        "external-secrets.io",
        "addons-bootstrap.yaml",
        {
            "secret-stores.yaml": "addons/bootstrap/secret-stores renders the ClusterSecretStores, "
            "and secret-stores-managed an ExternalSecret",
            "dashboards.yaml": "dashboards/base renders the Grafana token's ExternalSecret",
            "addons-ai-platform-kustomize.yaml": "addons/ai-platform/envoy-ai-gateway-seeds "
            "renders the gateway's two seed ExternalSecrets",
        },
    ),
    CrdEdge(
        "cilium.io",
        "addons-networking.yaml",
        {
            "addons-agent-operator.yaml": "the operator chart renders a CiliumNetworkPolicy",
            "addons-security-kustomize.yaml": "addons/security/falco-resources renders the "
            "CiliumNetworkPolicy that holds Falco's :8765 to its callers",
        },
        registered_at_runtime="the Cilium operator registers the cilium.io CRDs when it starts, "
        "and the chart renders none",
    ),
    CrdEdge(
        "karpenter.sh",
        "addons-karpenter.yaml",
        {
            "addons-operations-kustomize.yaml": "addons/operations/karpenter-resources renders the "
            "NodePools",
        },
    ),
    CrdEdge(
        "karpenter.k8s.aws",
        "addons-karpenter.yaml",
        {
            "addons-operations-kustomize.yaml": "addons/operations/karpenter-resources renders the "
            "EC2NodeClasses",
        },
    ),
    CrdEdge(
        "grafana.integreatly.org",
        "addons-observability.yaml",
        {
            "dashboards.yaml": "dashboards/base renders the Grafana CR, its datasources, folders, "
            "dashboards, alert rule groups, contact points and notification policy",
        },
    ),
    # The operator chart installs the agent platform's CRDs.
    CrdEdge(
        "platform.nanohype.dev",
        "addons-agent-operator.yaml",
        {
            "agent-platform.yaml": "addons/ai-platform/agent-platform renders the Platform and its "
            "Tenant",
            "portal-tenants.yaml": "the tenant boundary manifests declare Platform and Tenant objects",
        },
    ),
    CrdEdge(
        "governance.nanohype.dev",
        "addons-agent-operator.yaml",
        {
            "agent-platform.yaml": "addons/ai-platform/agent-platform renders the BudgetPolicy",
            "portal-tenants.yaml": "the tenant boundary manifests declare BudgetPolicy objects",
        },
    ),
    CrdEdge(
        "agents.nanohype.dev",
        "addons-agent-operator.yaml",
        {
            "agent-platform.yaml": "addons/ai-platform/agent-platform renders the ModelGateway",
            "portal-tenants.yaml": "the tenant boundary manifests declare the agent-plane objects",
        },
    ),
]

# Consumers whose manifests no render here can see, so `--rendered` takes their
# edges from the record alone. Their protections are checked like any other.
UNRENDERED = {
    "portal-tenants.yaml": "it applies the tenants repository each cluster's Secret names "
    "(gitops/tenants-repo-url), which this checkout never holds",
}


def go_duration(text: Any) -> float:
    """Seconds in a backoff duration as Argo CD parses one: a bare integer is
    seconds, anything else is a Go duration such as "5s", "3m" or "1m30s"
    (argo-cd v3.4.2, pkg/apis/application/v1alpha1/types.go,
    parseStringToDuration)."""
    s = str(text).strip()
    if re.fullmatch(r"\d+", s):
        return float(s)
    units = {"ns": 1e-9, "us": 1e-6, "µs": 1e-6, "ms": 1e-3, "s": 1.0, "m": 60.0, "h": 3600.0}
    part = r"(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|ms|s|m|h)"
    if not re.fullmatch(f"(?:{part})+", s):
        raise ValueError(f"{text!r} is not a duration Argo CD parses")
    return sum(float(n) * units[u] for n, u in re.findall(part, s))


def backoff_of(retry: Mapping[str, Any]) -> tuple[float, float, float]:
    """A retry's backoff as Argo CD reads it: its first wait in seconds, the
    factor each wait grows by, and the cap in seconds. Every field must be
    stated: the defaults Argo CD falls back on live in another file, and this
    gate reads none of it."""
    backoff = retry["backoff"]
    return (
        go_duration(backoff["duration"]),
        float(backoff["factor"]),
        go_duration(backoff["maxDuration"]),
    )


def retry_budget(retry: Mapping[str, Any]) -> float:
    """Seconds an Application waits across every retry its policy allows.

    Argo CD waits duration * factor^n before retry n, counting from 0, capped
    at maxDuration when that is positive (argo-cd v3.4.2,
    pkg/apis/application/v1alpha1/types.go, RetryStrategy.NextRetryAt). A
    negative limit retries without end. Its backoff is read all the same, since
    its cap is how often it tries."""
    limit = int(retry["limit"])
    duration, factor, cap = backoff_of(retry)
    if limit < 0:
        return math.inf
    total = 0.0
    for n in range(limit):
        wait = duration * factor**n
        total += min(cap, wait) if cap > 0 else wait
    return total


# A bare field reference standing as a whole scalar value, the one Go template
# action whose result cannot add or remove a key: `prune: {{ .autoPrune }}`.
SCALAR_FIELD = re.compile(r"^(\s*[^\s:#'\"-][^:#]*:\s*)\{\{-?\s*\.[A-Za-z_]\w*\s*-?\}\}\s*$")

# A conditional action alone on its line: `{{- if ... }}`, `{{- else if ... }}`,
# `{{- else }}` or `{{- end }}`. Its left trim takes the line out with the
# newline before it, and without one the line renders blank, so either way the
# lines of each arm render as they stand. A right trim would join the line after
# it to the line before, so a line closing with one is not read as a conditional.
CONDITIONAL = re.compile(r"\s*\{\{-?\s*(?:(if|else\s+if)\s[^{}]*?|(else|end))(?<!-)\s*\}\}\s*")

# Every choice of arms is parsed as its own rendering, and each conditional
# multiplies their number by its arms, so a patch with more than this many is
# not read. The patches this catalog carries have at most two.
PATCH_RENDERINGS_READ = 256


class _Unread(Exception):
    """A templatePatch holds an action this gate does not read."""


def _conditional(line: str) -> str | None:
    """`if`, `else if`, `else` or `end` for a line holding only that action."""
    match = CONDITIONAL.fullmatch(line)
    if match is None:
        return None
    return " ".join((match.group(1) or match.group(2)).split())


def _renderings(lines: list[str]) -> list[list[str]]:
    """Every sequence of lines `lines` can render, one for each choice of arm at
    each conditional, with every bare field reference standing as a scalar value
    replaced by a placeholder. A conditional with no `else` can render no arm.

    Raises _Unread on any other action, on a conditional that is not closed or
    an arm outside one, and past PATCH_RENDERINGS_READ renderings."""
    pos = 0

    def sequence(depth: int) -> list[list[str]]:
        # The lines up to the `else if`, `else` or `end` that closes this arm,
        # or to the end of the patch at the top level.
        nonlocal pos
        out: list[list[str]] = [[]]
        while pos < len(lines):
            line = lines[pos]
            word = _conditional(line)
            if word is not None and word != "if":
                if depth == 0:
                    raise _Unread
                return out
            pos += 1
            if word == "if":
                choices = arms(depth + 1)
                if len(out) * len(choices) > PATCH_RENDERINGS_READ:
                    raise _Unread
                out = [head + tail for head in out for tail in choices]
                continue
            if "{{" in line:
                field_ref = SCALAR_FIELD.match(line)
                if not field_ref:
                    raise _Unread
                line = field_ref.group(1) + '"<rendered>"'
            out = [head + [line] for head in out]
        if depth:
            raise _Unread
        return out

    def arms(depth: int) -> list[list[str]]:
        # After an `if`: its arm, each `else if` arm and an `else` arm, through
        # the `end` that closes them. sequence() returns only at one of those.
        nonlocal pos
        out = sequence(depth)
        final = False
        while True:
            word = _conditional(lines[pos])
            pos += 1
            if word == "end":
                return out if final else out + [[]]
            if final:
                raise _Unread
            final = word == "else"
            out = out + sequence(depth)

    return sequence(0)


def _rendered_policy_keys(text: str) -> set[str] | None:
    """The syncPolicy keys one rendering of a templatePatch writes, or None when
    it is not a patch to an Application's spec."""
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return None
    if doc is None:
        return set()
    spec = doc.get("spec", {}) if isinstance(doc, dict) else None
    if not isinstance(spec, dict):
        return None
    if "syncPolicy" not in spec:
        return set()
    policy = spec["syncPolicy"]
    # null removes the template's policy outright; anything else is not one.
    return set(policy) if isinstance(policy, dict) else None


def patched_policy_keys(patch: str) -> set[str] | None:
    """The syncPolicy keys a templatePatch can write, or None when which keys
    it writes depends on what it renders.

    The ApplicationSet controller renders a templatePatch for each generated
    Application and applies it as a strategic merge, so the patch changes the
    keys it names and nothing else. A conditional alone on its line chooses
    which lines render, so every choice of arms is read as a rendering of its
    own, and the keys are those any of them writes: an arm left out can put the
    lines after it under another parent, which reading the arms together would
    miss. A bare field reference standing as a scalar value is read as a
    placeholder, since it can only change a value. Any other action can change
    which keys there are, and this gate does not render Go."""
    try:
        renderings = _renderings(patch.splitlines())
    except _Unread:
        return None
    written: set[str] = set()
    for lines in renderings:
        keys = _rendered_policy_keys("\n".join(lines))
        if keys is None:
            return None
        written |= keys
    return written


def consumer_problems(name: str, doc: Mapping[str, Any]) -> list[str]:
    """Why the Applications `doc` generates could not wait for a CRD another
    Application installs; empty when they can."""
    spec = doc.get("spec") or {}
    patch = spec.get("templatePatch")
    if isinstance(patch, str):
        written = patched_policy_keys(patch)
        if written is None:
            return [
                f"{name}: what its templatePatch writes depends on what it renders, so "
                f"whether its Applications keep the template's syncPolicy cannot be judged here"
            ]
        replaced = sorted(written & {"syncOptions", "retry"})
        if replaced:
            return [
                f"{name}: its templatePatch writes syncPolicy {' and '.join(replaced)}, which "
                f"replaces the template's for each Application, so what a consumer's "
                f"Applications carry cannot be judged from the template"
            ]
    policy = ((spec.get("template") or {}).get("spec") or {}).get("syncPolicy") or {}
    problems = []
    if SKIP_DRY_RUN not in (policy.get("syncOptions") or []):
        problems.append(
            f"{name}: renders a kind another Application installs but does not set "
            f"{SKIP_DRY_RUN}, so on a new cluster a dry run of the missing kind fails "
            f"its whole sync"
        )
    retry = policy.get("retry")
    try:
        budget = retry_budget(retry) if isinstance(retry, Mapping) else 0.0
    except (KeyError, TypeError, ValueError) as exc:
        return problems + [
            f"{name}: its retry policy does not state limit, duration, factor and "
            f"maxDuration in a form Argo CD reads ({exc!r})"
        ]
    if budget != math.inf:
        problems.append(
            f"{name}: retries for {budget:.0f}s in all and then stops, and automated "
            f"sync does not retry a revision whose last sync failed, so a provider "
            f"slower than that leaves it failed until the next commit. A consumer "
            f"retries until its provider has installed the CRD (limit "
            f"{CONSUMER_RETRY['limit']}, refresh, backoff {CONSUMER_RETRY['backoff']})"
        )
    elif isinstance(retry, Mapping) and backoff_of(retry) != backoff_of(CONSUMER_RETRY):
        problems.append(
            f"{name}: retries without end on the backoff {retry['backoff']}, not the "
            f"consumer backoff {CONSUMER_RETRY['backoff']}. Once the waits reach the cap, "
            f"the cap is how often it tries: with none (maxDuration 0) they grow without "
            f"bound, and with a longer one a consumer whose CRDs have arrived waits up to "
            f"that long to sync"
        )
    return problems


def refresh_problems(docs: Mapping[str, Any]) -> tuple[list[str], list[str]]:
    """E: (problems, report lines). Every ApplicationSet whose Applications
    retry without end refreshes.

    A templatePatch is read as C reads one, and one that writes the retry, or
    whose keys depend on what it renders, is refused: what the Applications
    carry cannot then be read from the template. A retry that states no limit
    makes none, since Argo CD reads an absent limit as 0, and one whose limit
    is not a number is refused by the ApplicationSet schema, so neither is one
    without end."""
    problems: list[str] = []
    lines: list[str] = []
    for name, doc in sorted(docs.items()):
        spec = doc.get("spec") or {}
        patch = spec.get("templatePatch")
        if isinstance(patch, str):
            written = patched_policy_keys(patch)
            if written is None:
                problems.append(
                    f"{name}: what its templatePatch writes depends on what it renders, "
                    f"so whether its Applications retry without end cannot be read from "
                    f"the template"
                )
                lines.append(f"  CONFLICT    {name}: its templatePatch cannot be read")
                continue
            if "retry" in written:
                problems.append(
                    f"{name}: its templatePatch writes syncPolicy retry, which replaces "
                    f"the template's for each Application, so whether one that retries "
                    f"without end refreshes cannot be read from the template"
                )
                lines.append(f"  CONFLICT    {name}: its templatePatch writes the retry")
                continue
        policy = ((spec.get("template") or {}).get("spec") or {}).get("syncPolicy") or {}
        retry = policy.get("retry")
        if not isinstance(retry, Mapping):
            continue
        try:
            unbounded = int(retry["limit"]) < 0
        except KeyError, TypeError, ValueError:
            continue
        if not unbounded:
            continue
        if retry.get("refresh") is True:
            lines.append(f"  ok          {name} retries without end, with refresh")
            continue
        problems.append(
            f"{name}: retries without end and without refresh, so every attempt "
            f"re-syncs the revision that failed, and a commit that fixes it is never "
            f"tried while the operation runs"
        )
        lines.append(f"  CONFLICT    {name} retries without end, without refresh")
    return problems, lines


def crd_problems(
    edges: Iterable[CrdEdge], appset_waves: Mapping[str, int], docs: Mapping[str, Any]
) -> tuple[list[str], list[str]]:
    """C: (problems, report lines) for every edge in the record."""
    problems: list[str] = []
    lines: list[str] = []
    edges = list(edges)
    providers = {e.provider for e in edges}
    for name in sorted(appset_waves):
        if name.endswith("-crds.yaml") and name not in providers:
            problems.append(
                f"CRD consumers: {name} installs CRDs but provides no group in "
                f"CRD_PRECEDENCE — declare which ApplicationSets render its kinds, or "
                f"record why none do"
            )
            lines.append(f"  UNDECLARED  {name}")

    consumers: set[str] = set()
    for edge in sorted(edges, key=lambda e: (e.group, e.provider)):
        if edge.provider not in appset_waves:
            problems.append(
                f"CRD consumers: provider {edge.provider} ({edge.group}) is not an "
                f"ApplicationSet with a sync-wave annotation"
            )
            lines.append(f"  MISSING     {edge.group:28} provider {edge.provider}")
            continue
        pw = appset_waves[edge.provider]
        if not edge.consumers:
            if not edge.note:
                problems.append(
                    f"CRD consumers: {edge.provider} lists no consumers of {edge.group} and "
                    f"gives no reason — an empty edge must say why it is empty"
                )
                lines.append(f"  UNEXPLAINED {edge.group:28} {edge.provider} @{pw}")
            else:
                lines.append(f"  none        {edge.group:28} {edge.provider} @{pw}")
            continue
        for consumer, evidence in sorted(edge.consumers.items()):
            if consumer not in appset_waves:
                problems.append(
                    f"CRD consumers: consumer {consumer} named for {edge.group} is not an "
                    f"ApplicationSet with a sync-wave annotation"
                )
                lines.append(f"  MISSING     {edge.group:28} consumer {consumer}")
                continue
            consumers.add(consumer)
            cw = appset_waves[consumer]
            if pw >= cw:
                problems.append(
                    f"CRD consumers: {consumer} (wave {cw}) renders {edge.group} objects but "
                    f"is not created after {edge.provider} (wave {pw}), which installs those "
                    f"CRDs ({evidence})"
                )
                lines.append(
                    f"  CONFLICT    {edge.group:28} {edge.provider} @{pw} -> {consumer} @{cw}"
                )
            else:
                lines.append(
                    f"  ok          {edge.group:28} {edge.provider} @{pw} -> {consumer} @{cw}"
                )
        problems.extend(version_lock_problems(edge, lines))

    for consumer in sorted(consumers):
        found = consumer_problems(consumer, docs.get(consumer) or {})
        problems.extend(found)
        mark = "CONFLICT" if found else "ok"
        lines.append(
            f"  {mark:11} {consumer} sets {SKIP_DRY_RUN} and retries until its CRDs arrive"
        )
    return problems, lines


def version_lock_problems(edge: CrdEdge, lines: list[str]) -> list[str]:
    """A CRD source split from a controller's chart, at the controller's tag."""
    lock = edge.version_lock
    if not lock:
        return []
    got = _target_revision(APPSET_DIR / edge.provider)
    chart_ver = _chart_version(APPSET_DIR / lock["appset"], lock["chart"])
    if chart_ver is None:
        lines.append(f"  MISSING     version lock  {lock['chart']} in {lock['appset']}")
        return [
            f"CRD version lock: chart '{lock['chart']}' not found in {lock['appset']} — the "
            f"lock cannot be evaluated"
        ]
    if chart_ver != lock["chart_version"]:
        lines.append(
            f"  STALE       version lock  records {lock['chart']} {lock['chart_version']}, "
            f"pin is {chart_ver}"
        )
        return [
            f"CRD version lock: {lock['appset']} pins chart {lock['chart']} {chart_ver}, but the "
            f"lock records the appVersion of {lock['chart_version']} — read `helm show chart "
            f"{lock['chart']} --version {chart_ver}`, record its appVersion here, and move "
            f"{edge.provider} to that tag in the same commit"
        ]
    if got != lock["app_version"]:
        lines.append(f"  CONFLICT    version lock  {got} != {lock['app_version']}")
        return [
            f"CRD version lock: {edge.provider} is pinned to '{got}' but {lock['appset']} pins "
            f"chart {lock['chart']} {chart_ver}, whose appVersion is '{lock['app_version']}' — "
            f"the controller and its CRDs would be different generations"
        ]
    lines.append(
        f"  ok          version lock  {edge.provider} @ {got} tracks {lock['chart']} {chart_ver}"
    )
    return []


# ── D. Chart locks ─────────────────────────────────────────────────────────

# Pairs of charts that are one release split in two — a controller and the
# CRD-only chart its CRDs moved into — and so must carry the same version. Each
# pin is read from the appset that carries it; a Renovate bump to one without
# the other would run a controller against CRDs from another generation, with
# every render green.
CHART_LOCKS: list[tuple[str, str, str]] = [
    ("addons-ai-platform.yaml", "gateway-helm", "gateway-crds-helm"),
    ("addons-ai-platform.yaml", "ai-gateway-helm", "ai-gateway-crds-helm"),
]


def chart_locks() -> list[str]:
    """Every CHART_LOCKS pair whose two pins disagree, or cannot be read."""
    problems = []
    for appset, controller, crds in CHART_LOCKS:
        got = {chart: _chart_version(APPSET_DIR / appset, chart) for chart in (controller, crds)}
        missing = [chart for chart, version in got.items() if version is None]
        if missing:
            problems.append(
                f"chart lock: {', '.join(missing)} not pinned in {appset} "
                f"— the lock cannot be evaluated"
            )
        elif got[controller] != got[crds]:
            problems.append(
                f"chart lock: {appset} pins {controller} {got[controller]} "
                f"but {crds} {got[crds]} — the controller and its CRDs "
                f"move together"
            )
    return problems


def _category(appset_file: str, path: str | None) -> str | None:
    if path:
        m = re.match(r"addons/([^/]+)/", path)
        if m:
            return m.group(1)
    return FILE_CATEGORY.get(appset_file)


def _list_elements(spec: dict) -> list[dict]:
    """Every list-generator element, via the shared walk.

    This returned on the FIRST list generator, and one appset here declares two —
    so the second generator's Applications were never band-checked. The count
    this gate prints is derived from the same list, so the omission could not
    show up in its own success line.
    """
    return gatelib.list_elements({"spec": spec})


def _target_revision(appset_file: pathlib.Path) -> str | None:
    """The git targetRevision of a single-source (manifest directory) appset."""
    docs = gatelib.read_yaml_all(appset_file)
    doc = docs[0] if docs else {}
    for src in doc["spec"]["template"]["spec"].get("sources") or [
        doc["spec"]["template"]["spec"].get("source") or {}
    ]:
        if src.get("repoURL", "").startswith("https://github.com/"):
            return src.get("targetRevision")
    return None


def _chart_version(appset_file: pathlib.Path, chart: str) -> str | None:
    """The pinned version of `chart` in a Helm-sourced appset."""
    docs = gatelib.read_yaml_all(appset_file)
    doc = docs[0] if docs else {}
    for src in doc["spec"]["template"]["spec"].get("sources") or []:
        if src.get("chart") == chart:
            return str(src.get("targetRevision"))
    for el in _list_elements(doc["spec"]):
        if el.get("chart") == chart:
            return str(el.get("chartVersion"))
    return None


def _single_path(spec: dict) -> str | None:
    for src in spec.get("template", {}).get("spec", {}).get("sources", []) or []:
        for vf in (src.get("helm", {}) or {}).get("valueFiles", []) or []:
            m = re.match(r"\$values/(.+)/values\.yaml$", vf)
            if m:
                return m.group(1)
        if src.get("path") and "{{" not in src["path"]:
            return src["path"]
    return None


# The README and the architecture overview each publish a sync-wave table, the
# first thing a reader consults to learn what is created when. Nothing compared
# them to the catalog, so they drifted both ways: a band whose addons were
# deleted went on being documented (wave 6 read "Accelerators (gpu-operator,
# nvidia-dra-driver)" for as long as those addons had not existed), and
# Applications went unlisted, or listed at a wave nothing sets.
#
# So each table names every Application, in backticks, by the name Argo CD gives
# it, and both are held to the catalog in both directions: a name no
# ApplicationSet generates, an Application a table leaves out, and a wave other
# than the one it syncs at all fail. A row still groups waves ("29-34") and
# summarises them, and its first and last are waves an Application in it syncs
# at. A name in a row spanning more than one wave carries its own in
# parentheses, `loki` (30), and a name in a row of one wave takes the row's.
README = REPO_ROOT / "README.md"
OVERVIEW = REPO_ROOT / "docs" / "architecture" / "overview.md"
WAVE_TABLES = (README, OVERVIEW)
WAVE_TABLE_HEADING = "## Sync Wave Ordering"
# A row's wave column: one wave, or the first and last of a band.
TABLE_WAVES = re.compile(r"(-?\d+)(?:\s*-\s*(-?\d+))?")
# An Application a row names, with the wave it syncs at when the row spans more
# than one. A backticked path, kind or field is not a name.
TABLE_APPLICATION = re.compile(r"`([a-z0-9](?:[a-z0-9-]*[a-z0-9])?)`(?:\s*\((-?\d+)\))?")
# An action in a template's metadata.name that reads one of a list element's
# fields, such as `{{ .appName }}`.
FIELD_REF = re.compile(r"\{\{-?\s*\.(\w+)\s*-?\}\}")


def application_name(appset: str, template_name: Any, fields: Mapping[str, Any]) -> str:
    """The name an Application carries, as the wave tables name it: the
    template's metadata.name with the list element's fields it reads filled in.

    Where the name reads anything else, such as a git generator's path, there is
    one Application per generated parameter, and the tables name the
    ApplicationSet instead, by its file name less `.yaml`."""

    def field_value(ref: re.Match[str]) -> str:
        return str(fields[ref.group(1)]) if ref.group(1) in fields else ref.group(0)

    name = FIELD_REF.sub(field_value, str(template_name or ""))
    return name if name and "{{" not in name else appset.removesuffix(".yaml")


def _shown(path: pathlib.Path) -> str:
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return path.name


def wave_table(text: str) -> tuple[list[str], list[list[str]]] | None:
    """The header cells and the rows of the first table under the wave-ordering
    heading, read outside fenced blocks, or None when there is no such table."""
    header: list[str] | None = None
    rows: list[list[str]] = []
    in_section = in_fence = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if line.startswith("#"):
            if header is not None:
                break
            in_section = line.strip() == WAVE_TABLE_HEADING
            continue
        if not in_section:
            continue
        if not line.startswith("|"):
            if header is not None:
                break
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if header is None:
            header = [cell.lower() for cell in cells]
        elif not set(line.strip()) <= set("|-: "):
            rows.append(cells)
    return None if header is None else (header, rows)


def _waves_text(waves: Iterable[int]) -> str:
    return " and ".join(str(w) for w in sorted(waves))


def wave_table_problems(doc: pathlib.Path, applications: Iterable[tuple[str, int]]) -> list[str]:
    """Why `doc`'s wave table differs from the catalog's Applications, given as
    (name, wave); empty when it names each, at the wave it syncs at, and nothing
    else."""
    label = _shown(doc)
    if not doc.is_file():
        return [f"{label} does not exist, so its wave table cannot be checked"]
    table = wave_table(doc.read_text(encoding="utf-8"))
    if table is None or not {"wave", "components"} <= set(table[0]):
        return [
            f"{label} has no table with Wave and Components columns under "
            f"'{WAVE_TABLE_HEADING}', so this check asserts nothing about it"
        ]
    header, rows = table
    wave_col, names_col = header.index("wave"), header.index("components")
    problems: list[str] = []
    documented: dict[str, set[int]] = {}
    for row in rows:
        if len(row) != len(header):
            problems.append(f"{label}: '{' | '.join(row)}' is not a row of {len(header)} columns")
            continue
        band = TABLE_WAVES.fullmatch(row[wave_col])
        if band is None:
            problems.append(f"{label}: '{row[wave_col]}' is neither a wave nor a band of waves")
            continue
        lo = int(band.group(1))
        hi = lo if band.group(2) is None else int(band.group(2))
        named = TABLE_APPLICATION.findall(row[names_col])
        held, before = set[int](), len(problems)
        if not named:
            problems.append(f"{label}: the row for {row[wave_col]} names no Application")
        for name, own in named:
            if own:
                wave = int(own)
            elif lo == hi:
                wave = lo
            else:
                problems.append(
                    f"{label}: `{name}` sits in the row for {row[wave_col]} without the "
                    f"wave it syncs at"
                )
                continue
            if not lo <= wave <= hi:
                problems.append(f"{label}: `{name}` ({wave}) sits in the row for {row[wave_col]}")
                continue
            documented.setdefault(name, set()).add(wave)
            held.add(wave)
        if held and len(problems) == before and (min(held), max(held)) != (lo, hi):
            problems.append(
                f"{label}: the row for {row[wave_col]} holds Applications at "
                f"{_band_text((min(held), max(held)))} alone"
            )
    generated: dict[str, set[int]] = {}
    for name, wave in applications:
        generated.setdefault(name, set()).add(wave)
    for name in sorted(documented.keys() | generated.keys()):
        stated, actual = documented.get(name, set()), generated.get(name, set())
        if not actual:
            problems.append(f"{label} names `{name}`, which no ApplicationSet generates")
        elif not stated:
            problems.append(f"{label} leaves out `{name}`, which syncs at {_waves_text(actual)}")
        elif stated != actual:
            problems.append(
                f"{label} puts `{name}` at {_waves_text(stated)}, where the catalog "
                f"syncs it at {_waves_text(actual)}"
            )
    return problems


# BANDS is the one statement of the bands this gate reads, and four documents
# state them again for a reader who never opens this script: CLAUDE.md's Sync
# Waves section, the validator agent's checklist, the add-addon command and the
# architecture overview's diagram. Each is held to BANDS and EXCEPTIONS both
# ways. A band or exception it leaves out, a name that is neither, a name it
# states twice and a range other than the one here all fail, and so does a
# statement this check can no longer find, which would otherwise pass by
# asserting nothing. CLAUDE.md's sentence and the diagram give the bands as the
# order they are created in, so a band after one created later fails there too,
# and the diagram's arrows run from each node to the one written after it.
BAND_RANGE = r"(?P<lo>-?\d+)(?:(?: to |-)(?P<hi>-?\d+))?"


class BandStatement(NamedTuple):
    """Where a document states the bands, and how it writes each one."""

    doc: pathlib.Path
    # How a reader knows the statement, for the message saying it is gone.
    what: str
    # The statement, in the first group.
    region: re.Pattern[str]
    # Each band in it: the whole match, or the first group where there is one.
    items: re.Pattern[str]
    # One band, read whole: its name, and the first and last wave it spans. A
    # note beside it may hold no digit, since nothing reads a wave written there.
    band: re.Pattern[str]
    # Whether it presents the bands as the order they are created in.
    ordered: bool = False
    # Whether it draws that order, as mermaid arrows between its nodes.
    drawn: bool = False


BAND_STATEMENTS = (
    BandStatement(
        REPO_ROOT / "CLAUDE.md",
        "the creation order in its Sync Waves section",
        re.compile(r"^Applications are created in order:\s([^.]+)\.$", re.M),
        re.compile(r"[^→/]+"),
        re.compile(rf"\s*(?P<name>[^()]+?)\s\({BAND_RANGE}\)\s*"),
        ordered=True,
    ),
    BandStatement(
        REPO_ROOT / ".claude" / "agents" / "validator.md",
        "the list under '### 7. Sync Wave Ordering'",
        # An item, and the indented lines it runs on to.
        re.compile(r"^### 7\. Sync Wave Ordering\n.*?\n((?:(?:- |  )[^\n]*\n)+)", re.M | re.S),
        re.compile(r"^- .*(?:\n  .*)*", re.M),
        re.compile(rf"- (?P<name>[^:]+): {BAND_RANGE}(?:\s+\([^()\d]*\))?"),
    ),
    BandStatement(
        REPO_ROOT / ".claude" / "commands" / "add-addon.md",
        "the list in its sync-wave step",
        re.compile(r"\*\*Sync wave\*\*:[^(.]*\(([^)]*)\)"),
        re.compile(r"[^,]+"),
        re.compile(rf"\s*(?P<name>[^:]+): {BAND_RANGE}\s*"),
    ),
    BandStatement(
        OVERVIEW,
        f"the diagram under '{WAVE_TABLE_HEADING}'",
        re.compile(rf"^{WAVE_TABLE_HEADING}\n.*?^```mermaid\n(.*?)^```", re.M | re.S),
        # Whatever shape a node is drawn in: [Wave ...], (Wave ...), {Wave ...}.
        re.compile(r"(?:\bWave |/ )([^/\[\](){}\"\n]+)"),
        re.compile(rf"\s*{BAND_RANGE}: (?P<name>.+?)\s*"),
        ordered=True,
        drawn=True,
    ),
)

# One end of a mermaid arrow: a node's id, and its text where it is given. One
# node alone, though mermaid lets `&` put several at one end.
NODE = re.compile(r'\s*(\w+)(?:[\[({]+("[^"]*"|[^"\])}]*)[\])}]+)?\s*')

# A band's name as the documents write it, lowercased with its spaces as
# hyphens and any note in parentheses dropped, where that is not its key here.
BAND_ALIASES = {
    "argo-workflows-crds": "workflow-crds",
    "gateway-api-crds": "gateway-crds",
}


def band_key(name: str) -> str:
    """The key a stated band's name reads as: `Argo Workflows CRDs` is
    workflow-crds, and `apps (dashboards)` is apps."""
    key = re.sub(r"\s+", "-", re.sub(r"\s*\(.*\)$", "", name.strip()).lower())
    return BAND_ALIASES.get(key, key)


def _band_text(band: tuple[int, int]) -> str:
    lo, hi = band
    return str(lo) if lo == hi else f"{lo} to {hi}"


def arrow_problems(label: str, diagram: str) -> list[str]:
    """Why the arrows a mermaid `diagram` draws are not one from each node to the
    node written after it, each node giving a wave. The arrows are the order a
    reader sees."""
    problems: list[str] = []
    nodes: dict[str, str] = {}
    arrows: list[tuple[str, str]] = []
    for line in diagram.splitlines():
        if re.fullmatch(r"\s*(?:(?:graph|flowchart) \w+\s*)?", line):
            continue
        ends = [NODE.fullmatch(end) for end in line.split("-->")]
        read = [(end[1], end[2]) for end in ends if end is not None]
        if len(read) != len(ends):
            problems.append(f"{label}: '{line.strip()}' is not nodes joined by arrows")
            continue
        for node, text in read:
            nodes[node] = nodes.get(node) or text or ""
        arrows += itertools.pairwise(node for node, _ in read)
    problems += [
        f"{label} draws {node}, which gives no wave"
        for node, text in nodes.items()
        if "Wave " not in text
    ]
    written = list(itertools.pairwise(nodes))
    problems += [
        f"{label} draws {a} --> {b}, and {b} is not the node written after {a}"
        for a, b in arrows
        if (a, b) not in written
    ]
    problems += [
        f"{label} draws no arrow from {a} to {b}, the node written after it"
        for a, b in written
        if (a, b) not in arrows
    ]
    return problems


def band_statement_problems(statement: BandStatement) -> list[str]:
    """Why `statement` differs from BANDS and EXCEPTIONS; empty when it states
    each band and exception once, at its range, names no other, and, where it
    gives them as the creation order, puts none after one created later and
    draws no other order."""
    label = _shown(statement.doc)
    if not statement.doc.is_file():
        return [f"{label} does not exist, so its bands cannot be checked"]
    found = statement.region.search(statement.doc.read_text(encoding="utf-8"))
    if found is None:
        return [
            f"{label} no longer holds {statement.what}, or writes it in a shape this check "
            f"does not read, so this check asserts nothing about it"
        ]
    body = found.group(1)
    if statement.drawn:
        # A comment is not in the picture, whatever band or arrow it holds.
        body = re.sub(r"^\s*%%.*$", "", body, flags=re.M)
    expected = {name: (band, "BANDS") for name, band in BANDS.items()}
    expected |= {addon: ((wave, wave), "EXCEPTIONS") for _, addon, wave in sorted(EXCEPTIONS)}
    problems = arrow_problems(label, body) if statement.drawn else []
    stated: dict[str, tuple[int, int]] = {}
    for item in statement.items.finditer(body):
        text = item.group(1) if statement.items.groups else item.group(0)
        band = statement.band.fullmatch(text)
        if band is None:
            problems.append(f"{label}: '{text.strip()}' in {statement.what} is not a band")
            continue
        key, lo = band_key(band["name"]), int(band["lo"])
        hi = lo if band["hi"] is None else int(band["hi"])
        if key not in expected:
            problems.append(
                f"{label} states a band for '{band['name'].strip()}', which is neither a "
                f"category in BANDS nor a documented exception"
            )
        elif key in stated:
            problems.append(f"{label} states {key} twice")
        else:
            stated[key] = (lo, hi)
    for key, (actual, source) in expected.items():
        if key not in stated:
            problems.append(f"{label} leaves out {key} ({_band_text(actual)})")
        elif stated[key] != actual:
            problems.append(
                f"{label} gives {key} {_band_text(stated[key])}, where {source} gives "
                f"{_band_text(actual)}"
            )
    # Two bands that share a wave are created together, in either order. One
    # that opens past another's last wave is created after it.
    ahead: list[str] = []
    for key in stated if statement.ordered else ():
        last = expected[key][0][1]
        later = next((other for other in ahead if expected[other][0][0] > last), None)
        if later is not None:
            problems.append(
                f"{label} puts {key} ({_band_text(expected[key][0])}) after {later} "
                f"({_band_text(expected[later][0])}), which is created later"
            )
        ahead.append(key)
    return problems


@dataclass
class Catalog:
    """What the offline assertions read out of applicationsets/."""

    appset_waves: dict[str, int] = field(default_factory=dict)
    apps: list[tuple[str, str, str, int]] = field(
        default_factory=list
    )  # appset, category, addon, wave
    # Every Application's name and wave, as the wave tables name them.
    applications: list[tuple[str, int]] = field(default_factory=list)
    docs: dict[str, Any] = field(default_factory=dict)
    # Applications whose wave cannot be read at all.
    unannotated: list[str] = field(default_factory=list)


def read_catalog(appset_dir: pathlib.Path) -> Catalog:
    cat = Catalog()
    for appset_file in sorted(appset_dir.glob("*.yaml")):
        docs = gatelib.read_yaml_all(appset_file)
        doc = docs[0] if docs else {}
        if not doc or doc.get("kind") != "ApplicationSet":
            continue
        name = appset_file.name
        cat.docs[name] = doc
        spec = doc["spec"]
        ann = doc["metadata"].get("annotations", {}) or {}
        if WAVE_ANNOTATION in ann:
            cat.appset_waves[name] = int(ann[WAVE_ANNOTATION])

        template_name = ((spec.get("template") or {}).get("metadata") or {}).get("name")
        elements = _list_elements(spec)
        if elements:
            for el in elements:
                path = el.get("path")
                category = _category(name, path)
                addon = (path or el.get("appName", "")).rsplit("/", 1)[-1]
                cat.apps.append((name, category or "", addon, int(el["syncWave"])))
                cat.applications.append(
                    (application_name(name, template_name, el), int(el["syncWave"]))
                )
            continue
        path = _single_path(spec)
        category = _category(name, path)
        tmpl_ann = spec.get("template", {}).get("metadata", {}).get("annotations", {}) or {}
        wave = tmpl_ann.get(WAVE_ANNOTATION, ann.get(WAVE_ANNOTATION))
        addon = (path or name).rsplit("/", 1)[-1]
        if wave is None:
            cat.unannotated.append(name)
            continue
        cat.apps.append((name, category or "", addon, int(wave)))
        cat.applications.append((application_name(name, template_name, {}), int(wave)))
    return cat


def category_problems(appset_waves: Mapping[str, int]) -> list[str]:
    """A: the primary ApplicationSets' waves never go backwards."""
    problems = []
    print("Category ordering (primary appset anchors):")
    prev_cat, prev_wave = None, None
    for cat, primary in PRIMARY_ORDER:
        if primary not in appset_waves:
            problems.append(
                f"category '{cat}': primary appset {primary} not found or has no sync-wave"
            )
            continue
        wave = appset_waves[primary]
        marker = "ok"
        if prev_wave is not None and wave < prev_wave:
            marker = "CONFLICT"
            problems.append(
                f"category ordering: {cat} (wave {wave}) is created before {prev_cat} "
                f"(wave {prev_wave}) — must be >= it"
            )
        print(f"  {marker:9} {cat:15} wave {wave:>3}  ({primary})")
        prev_cat, prev_wave = cat, wave
    return problems


def band_problems(apps: Iterable[tuple[str, str, str, int]]) -> list[str]:
    """B: every Application's wave inside its category's band."""
    problems = []
    print("\nPer-Application wave bands:")
    for name, cat, addon, wave in apps:
        if not cat:
            problems.append(f"{name}: cannot classify addon '{addon}' into a category")
            continue
        if (cat, addon, wave) in EXCEPTIONS:
            print(f"  allow     {cat:15} {addon:24} wave {wave:>3}  (documented exception)")
            continue
        if cat not in BANDS:
            problems.append(f"{name}: category '{cat}' has no documented wave band")
            continue
        lo, hi = BANDS[cat]
        if not lo <= wave <= hi:
            problems.append(f"{name}: {addon} wave {wave} outside {cat} band [{lo}, {hi}]")
            print(f"  CONFLICT  {cat:15} {addon:24} wave {wave:>3}  (band [{lo}, {hi}])")
    return problems


def check_offline() -> int:
    cat = read_catalog(APPSET_DIR)
    errors: list[str] = [
        f"{n}: single-source Application carries no {WAVE_ANNOTATION} annotation, "
        f"so its band cannot be checked"
        for n in cat.unannotated
    ]
    errors.extend(category_problems(cat.appset_waves))
    errors.extend(band_problems(cat.apps))

    print("\nCRD consumers (created after the provider, and able to wait for it):")
    crd, lines = crd_problems(CRD_PRECEDENCE, cat.appset_waves, cat.docs)
    errors.extend(crd)
    for line in lines:
        print(line)

    print("\nUnbounded retries (each with refresh):")
    unbounded, lines = refresh_problems(cat.docs)
    errors.extend(unbounded)
    for line in lines:
        print(line)

    print("\nWave tables (every Application, at the wave it syncs at):")
    for doc in WAVE_TABLES:
        table_problems = wave_table_problems(doc, cat.applications)
        errors.extend(table_problems)
        names = len({name for name, _ in cat.applications})
        state = "CONFLICT" if table_problems else "ok"
        print(f"  {state:9} {_shown(doc)} ({names} Applications)")

    print("\nThe bands, as each document states them:")
    for statement in BAND_STATEMENTS:
        stated_problems = band_statement_problems(statement)
        errors.extend(stated_problems)
        state = "CONFLICT" if stated_problems else "ok"
        print(f"  {state:9} {_shown(statement.doc)}: {statement.what}")

    print("\nChart locks (a controller and its CRD chart at one version):")
    lock_problems = chart_locks()
    errors.extend(lock_problems)
    for appset, controller, crds in CHART_LOCKS:
        bad = any(controller in p and crds in p for p in lock_problems)
        print(f"  {'CONFLICT' if bad else 'ok':9} {controller} = {crds}  ({appset})")

    if errors:
        print(f"\n{len(errors)} sync-wave conflict(s):", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"\nAll {len(cat.apps)} Applications respect the documented wave ordering.")
    return 0


# ── --rendered: the record against the renders ─────────────────────────────

# Seconds one kustomize build may run before the gate gives up on it.
KUSTOMIZE_TIMEOUT = 300

# The program that names every kind the API server serves without a CRD, and the
# seconds building it and asking it may take.
BUILTIN_PROGRAM_DIR = REPO_ROOT / "scripts" / "builtinkinds"
GO_BUILD_TIMEOUT = 600
GO_CALL_TIMEOUT = 120

Edge = tuple[str, str, str]  # (group, provider ApplicationSet, consumer ApplicationSet)
App = tuple[str, str]  # (ApplicationSet, the Application's source path)
Kind = tuple[str, str]  # (group, kind); the core group is ""
# (PriorityClass, ApplicationSet creating it, ApplicationSet whose pod names it)
ClassUse = tuple[str, str, str]

# The two PriorityClasses the API server creates itself when it starts, and the
# only names it lets carry the reserved `system-` prefix: systemPriorityClasses in
# Kubernetes' pkg/apis/scheduling/v1/helpers.go, created by the
# scheduling/bootstrap-system-priority-classes post-start hook, at the v1.37.3
# whose client libraries scripts/builtinkinds pins.
SYSTEM_PRIORITY_CLASSES = frozenset({"system-node-critical", "system-cluster-critical"})


def _load(name: str, file: str) -> ModuleType:
    """A sibling gate, loaded by path: its file name is hyphenated."""
    path = pathlib.Path(__file__).resolve().parent / file
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader, f"{path} is not loadable as a module"
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # a dataclass resolves its annotations here
    spec.loader.exec_module(module)
    return module


_ManifestLoader: Any = type("_ManifestLoader", (getattr(yaml, "CSafeLoader", yaml.SafeLoader),), {})
# A plain `=` scalar resolves to YAML 1.1's value tag, which a safe loader has no
# constructor for; the API server reads it as the string "=".
_ManifestLoader.add_constructor(
    "tag:yaml.org,2002:value", lambda loader, node: loader.construct_scalar(node)
)


def manifest_objects(text: str) -> list[dict[str, Any]]:
    """Every object a manifest stream holds: each document that is a mapping with a kind."""
    return [
        doc
        for doc in yaml.load_all(text, Loader=_ManifestLoader)
        if isinstance(doc, dict) and doc.get("kind")
    ]


def api_group(doc: Mapping[str, Any]) -> str:
    """The API group an object's apiVersion names; the core group is ""."""
    api_version = str(doc.get("apiVersion", ""))
    return api_version.partition("/")[0] if "/" in api_version else ""


def manifest_kinds(
    objects: Iterable[Mapping[str, Any]],
) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """(the (group, kind) of every object, the (group, kind) every CRD defines)."""
    kinds: set[tuple[str, str]] = set()
    crds: set[tuple[str, str]] = set()
    for doc in objects:
        group = api_group(doc)
        kinds.add((group, str(doc["kind"])))
        if doc["kind"] == "CustomResourceDefinition" and group == "apiextensions.k8s.io":
            spec = doc.get("spec") or {}
            crds.add((str(spec.get("group")), str((spec.get("names") or {}).get("kind"))))
    return kinds, crds


def pod_specs(node: Any) -> Iterator[Mapping[str, Any]]:
    """Every pod spec in `node`, however deep it sits: a mapping with a list of
    containers, which is what the API requires of one. A workload's template, a
    CronJob's job template and a custom resource's embedded pod spec are all read
    the same way."""
    if isinstance(node, Mapping):
        if isinstance(node.get("containers"), list):
            yield node
        for value in node.values():
            yield from pod_specs(value)
    elif isinstance(node, list):
        for value in node:
            yield from pod_specs(value)


def priority_classes(objects: Iterable[Mapping[str, Any]]) -> tuple[set[str], set[str]]:
    """(the PriorityClasses the objects create, the classes their pods name)."""
    created: set[str] = set()
    named: set[str] = set()
    for doc in objects:
        if doc["kind"] == "PriorityClass" and api_group(doc) == "scheduling.k8s.io":
            created.add(str((doc.get("metadata") or {}).get("name")))
        for spec in pod_specs(doc):
            name = spec.get("priorityClassName")
            if isinstance(name, str) and name:
                named.add(name)
    return created, named


def plurals(kind: str) -> set[str]:
    """The plural names a CRD for `kind` could carry, for a CRD recorded by name."""
    lower = kind.lower()
    out = {lower + "s", lower + "es"}
    if lower.endswith("y"):
        out.add(lower[:-1] + "ies")
    return out


@dataclass
class Fleet:
    """What every Application renders and installs, by Application."""

    renders: dict[App, set[tuple[str, str]]] = field(default_factory=dict)
    installs: dict[App, set[tuple[str, str]]] = field(default_factory=dict)
    # CRDs recorded rather than rendered: a whole group, or a CRD by name.
    group_owners: dict[str, set[App]] = field(default_factory=dict)
    named_owners: dict[tuple[str, str], set[App]] = field(default_factory=dict)  # (group, plural)
    # The PriorityClasses each Application creates, and the classes its pods name.
    classes: dict[App, set[str]] = field(default_factory=dict)
    named_classes: dict[App, set[str]] = field(default_factory=dict)

    def add(self, app: App, text: str) -> None:
        objects = manifest_objects(text)
        kinds, crds = manifest_kinds(objects)
        self.renders.setdefault(app, set()).update(kinds)
        self.installs.setdefault(app, set()).update(crds)
        created, named = priority_classes(objects)
        self.classes.setdefault(app, set()).update(created)
        self.named_classes.setdefault(app, set()).update(named)

    def providers(self, group: str, kind: str) -> set[App]:
        found = {a for a, crds in self.installs.items() if (group, kind) in crds}
        found |= self.group_owners.get(group, set())
        for plural in plurals(kind):
            found |= self.named_owners.get((group, plural), set())
        return found

    def edges(self) -> set[Edge]:
        out: set[Edge] = set()
        for app, kinds in self.renders.items():
            for group, kind in kinds:
                for provider in self.providers(group, kind):
                    if provider != app:
                        out.add((group, provider[0], app[0]))
        return out

    def class_uses(self) -> tuple[set[ClassUse], dict[str, set[App]]]:
        """(each class a pod names, with an ApplicationSet creating it and the one
        whose pod names it; each class a pod names that neither an Application
        nor the API server creates, with every Application naming it)."""
        creators: dict[str, set[str]] = {}
        for app, created in self.classes.items():
            for name in created:
                creators.setdefault(name, set()).add(app[0])
        uses: set[ClassUse] = set()
        missing: dict[str, set[App]] = {}
        for app, named in self.named_classes.items():
            for name in named - SYSTEM_PRIORITY_CLASSES:
                if name not in creators:
                    missing.setdefault(name, set()).add(app)
                for provider in creators.get(name, set()):
                    uses.add((name, provider, app[0]))
        return uses, missing

    def unserved(self, builtin: Set[Kind]) -> dict[Kind, set[App]]:
        """Each kind an Application renders that is not built in and that no
        Application installs, with every Application that renders it."""
        out: dict[Kind, set[App]] = {}
        for app, kinds in self.renders.items():
            for group, kind in kinds:
                if (group, kind) not in builtin and not self.providers(group, kind):
                    out.setdefault((group, kind), set()).add(app)
        return out


def render_fleet(edges: Iterable[CrdEdge]) -> tuple[Fleet, list[str]]:
    """Render every Application this checkout can see; (fleet, what could not be read)."""
    ra = _load("render_addons", "render-addons.py")
    dms = _load("check_directory_manifest_size", "check-directory-manifest-size.py")
    fleet = Fleet()
    failures: list[str] = []

    for unit in ra.discover():
        if unit.chart in ra.SKIP_CHARTS:
            continue
        for env in ra.ENVIRONMENTS:
            ok, message, manifest = ra.template(unit, env)
            if not ok:
                failures.append(f"{unit.chart}@{unit.version} ({env}) did not render: {message}")
            elif message == "rendered":
                fleet.add((unit.appset, unit.path), manifest)

    envs = dms.environments()
    owners = {d.appset for d in ra.DIRECTORY_OWNERS}
    for path in sorted(APPSET_DIR.glob("*.yaml")):
        for doc in gatelib.read_yaml_all(path):
            if not isinstance(doc, dict) or doc.get("kind") != "ApplicationSet":
                continue
            for src in dms.sources_of(doc):
                failures += _render_source(fleet, dms, path.name, doc, src, envs, owners)

    for d in ra.DIRECTORY_OWNERS:
        app = (d.appset, d.source[2])
        for group in d.crd_groups:
            fleet.group_owners.setdefault(group, set()).add(app)
        for key in d.objects:
            kind, _, name = key.partition("/")
            if kind == "CustomResourceDefinition":
                plural, _, group = name.partition(".")
                fleet.named_owners.setdefault((group, plural), set()).add(app)
    for edge in edges:
        if edge.registered_at_runtime:
            fleet.group_owners.setdefault(edge.group, set()).add((edge.provider, "<runtime>"))
    return fleet, failures


def _render_source(
    fleet: Fleet,
    dms: ModuleType,
    appset: str,
    doc: dict,
    src: dict,
    envs: list[str],
    owners: set[str],
) -> list[str]:
    """Render one ApplicationSet source into `fleet`; what could not be read."""
    if "path" not in src:
        return []  # a chart source, rendered through render-addons.py's units, or a $values ref
    if dms.explicit_type(src) == "Helm":
        return [f"{appset} reads a Helm chart from a path, which nothing here renders"]
    if dms.URL_ANNOTATION not in str(src.get("repoURL", "")):
        if appset in owners or appset in UNRENDERED:
            return []
        return [
            f"{appset} reads {src.get('repoURL')} at {src.get('targetRevision')}, which nothing "
            f"here renders: record what it installs in render-addons.py's DIRECTORY_OWNERS, or "
            f"why its edges cannot be rendered in UNRENDERED"
        ]
    failures = []
    for expanded in dms.expansions(str(src["path"]), doc, envs):
        local = REPO_ROOT / expanded
        if "{{" in expanded or not local.is_dir():
            continue
        kind = dms.explicit_type(src) or dms.discovered_type(local)
        app = (appset, expanded.split("/overlays/", 1)[0])
        if kind == "Kustomize":
            proc = gatelib.run(
                ["kustomize", "build", "--enable-helm", str(local)],
                timeout=KUSTOMIZE_TIMEOUT,
                what=f"kustomize build of {expanded}",
            )
            if proc.returncode != 0:
                failures.append(f"kustomize could not build {expanded}: {proc.stderr.strip()}")
                continue
            fleet.add(app, proc.stdout)
            continue
        recurse = bool((src.get("directory") or {}).get("recurse"))
        files = local.rglob("*") if recurse else local.glob("*")
        for f in sorted(files):
            if f.suffix in (".yaml", ".yml") and f.is_file():
                fleet.add(app, f.read_text(encoding="utf-8"))
    return failures


def cannot_run(message: str) -> NoReturn:
    print(f"Cannot run: {message}")
    sys.exit(gatelib.CANNOT_RUN)


def builtin_kinds() -> tuple[str, frozenset[Kind]]:
    """(the client-go version that answered, every (group, kind) the API server
    serves without a CRD), from scripts/builtinkinds. A program that does not
    build or does not answer stops the gate."""
    with tempfile.TemporaryDirectory() as tmp:
        binary = pathlib.Path(tmp) / "builtinkinds"
        built = gatelib.run(
            ["go", "build", "-o", str(binary), "."],
            timeout=GO_BUILD_TIMEOUT,
            what="go build of scripts/builtinkinds",
            cwd=BUILTIN_PROGRAM_DIR,
        )
        if built.returncode != 0:
            cannot_run(f"scripts/builtinkinds does not build:\n{built.stderr.strip()}")
        asked = gatelib.run([str(binary)], timeout=GO_CALL_TIMEOUT, what="builtinkinds")
    if asked.returncode != 0:
        cannot_run(f"builtinkinds exited {asked.returncode}:\n{asked.stderr.strip()}")
    return read_builtin(asked.stdout)


def read_builtin(stdout: str) -> tuple[str, frozenset[Kind]]:
    """The library version and the kinds an answer from builtinkinds names. An
    answer naming no kind stops the gate: with nothing built in, every object
    the fleet renders would read as a custom resource."""
    try:
        answer = json.loads(stdout)
    except json.JSONDecodeError as exc:
        cannot_run(f"builtinkinds answered with no JSON: {exc}")
    if not isinstance(answer, dict):
        cannot_run(f"builtinkinds answered {type(answer).__name__}, not an object")
    named = answer.get("kinds")
    if not isinstance(named, list) or not named:
        cannot_run("builtinkinds named no kind, so every rendered object would read as custom")
    kinds: set[Kind] = set()
    for entry in named:
        fields = entry if isinstance(entry, dict) else {}
        group, kind = fields.get("group"), fields.get("kind")
        if not isinstance(group, str) or not isinstance(kind, str) or not kind:
            cannot_run(f"builtinkinds answered {entry!r}, which names no kind")
        kinds.add((group, kind))
    library = answer.get("library")
    return (library if isinstance(library, str) else "unknown"), frozenset(kinds)


def unserved_problems(unserved: Mapping[Kind, Set[App]], builtin: Set[Kind]) -> list[str]:
    """A finding for each kind an Application renders that the API server will
    not serve: no CRD an Application installs defines it, and it is not built
    in, either because its group is a custom one or because a built-in group
    has no such kind."""
    builtin_groups = {group for group, _ in builtin}
    problems = []
    for (group, kind), apps in sorted(unserved.items()):
        who = ", ".join(f"{appset} ({path})" for appset, path in sorted(apps))
        if group in builtin_groups:
            problems.append(
                f"{who} renders {kind} in the built-in {group or 'core'} group, which the "
                f"API server serves without a {kind}: correct the manifest's kind or apiVersion"
            )
        else:
            problems.append(
                f"{who} renders {kind} ({group}), which the API server serves only once a CRD "
                f"defines it, and no Application installs that CRD: install it through an "
                f"Application and record the edge in CRD_PRECEDENCE, or record the controller "
                f"that registers it when it starts"
            )
    return problems


def recorded_edges(edges: Iterable[CrdEdge]) -> set[Edge]:
    """The record's edges a render can show: every one but an UNRENDERED consumer's."""
    return {
        (e.group, e.provider, consumer)
        for e in edges
        for consumer in e.consumers
        if consumer not in UNRENDERED
    }


def edge_drift(derived: set[Edge], recorded: set[Edge]) -> list[str]:
    problems = [
        f"{consumer} renders {group} objects, whose CRDs {provider} installs, and "
        f"CRD_PRECEDENCE does not say so: record the edge and give {consumer} "
        f"{SKIP_DRY_RUN} and the consumer retry"
        for group, provider, consumer in sorted(derived - recorded)
    ]
    problems += [
        f"CRD_PRECEDENCE says {consumer} renders {group} objects that {provider} installs, "
        f"and no render shows it: correct the record"
        for group, provider, consumer in sorted(recorded - derived)
    ]
    return problems


def priority_class_problems(
    uses: Iterable[ClassUse], missing: Mapping[str, Set[App]], appset_waves: Mapping[str, int]
) -> tuple[list[str], list[str]]:
    """(problems, report lines): each class a pod names is created by an
    ApplicationSet at a lower wave than the pod's own. Where more than one
    creates a class, the earliest is the one a pod waits for."""
    problems: list[str] = []
    lines: list[str] = []
    providers: dict[tuple[str, str], set[str]] = {}
    for name, provider, consumer in uses:
        providers.setdefault((name, consumer), set()).add(provider)
    for (name, consumer), creating in sorted(providers.items()):
        unread = sorted(a for a in creating | {consumer} if a not in appset_waves)
        if unread:
            problems.append(
                f"PriorityClass {name}: {', '.join(unread)} is not an ApplicationSet with a "
                f"sync-wave annotation, so when its Applications are created cannot be read"
            )
            lines.append(f"  UNREAD      {name:24} {', '.join(sorted(creating))} -> {consumer}")
            continue
        provider = min(creating, key=lambda a: (appset_waves[a], a))
        pw, cw = appset_waves[provider], appset_waves[consumer]
        if pw >= cw:
            problems.append(
                f"{consumer} (wave {cw}) renders pods naming PriorityClass {name} but is not "
                f"created after {provider} (wave {pw}), which creates it: on a new cluster the "
                f"API server refuses those pods until the class exists"
            )
            lines.append(f"  CONFLICT    {name:24} {provider} @{pw} -> {consumer} @{cw}")
        else:
            lines.append(f"  ok          {name:24} {provider} @{pw} -> {consumer} @{cw}")
    for name, apps in sorted(missing.items()):
        who = ", ".join(f"{appset} ({path})" for appset, path in sorted(apps))
        problems.append(
            f"{who} renders pods naming PriorityClass {name}, which neither an Application nor "
            f"the API server creates: the API server refuses every one of those pods"
        )
        lines.append(f"  MISSING     {name:24} <- {', '.join(sorted({a for a, _ in apps}))}")
    return problems, lines


def check_rendered() -> int:
    library, builtin = builtin_kinds()
    fleet, failures = render_fleet(CRD_PRECEDENCE)
    if failures:
        print("Cannot run: the fleet did not render, so its CRD edges cannot be derived:")
        for f in failures:
            print(f"  {f}")
        return gatelib.CANNOT_RUN
    derived = fleet.edges()
    if not fleet.renders or not derived:
        print(
            f"Cannot run: rendered {len(fleet.renders)} Application(s) and found "
            f"{len(derived)} CRD edge(s). Every catalog has some, so the derivation read "
            f"nothing, and a clean comparison would describe the derivation, not the fleet."
        )
        return gatelib.CANNOT_RUN
    uses, missing = fleet.class_uses()
    if not uses:
        print(
            f"Cannot run: no pod in the {len(fleet.renders)} Application(s) rendered names a "
            f"PriorityClass an Application creates. This catalog's pods name several, so the "
            f"derivation read nothing, and a clean result would describe the derivation, not "
            f"the fleet."
        )
        return gatelib.CANNOT_RUN
    recorded = recorded_edges(CRD_PRECEDENCE)
    print(f"Rendered {len(fleet.renders)} Applications; {len(derived)} CRD edge(s):")
    for group, provider, consumer in sorted(derived):
        mark = "ok" if (group, provider, consumer) in recorded else "UNRECORDED"
        print(f"  {mark:10} {group:28} {provider} -> {consumer}")
    for consumer, reason in sorted(UNRENDERED.items()):
        print(f"  recorded   {consumer}: not rendered, because {reason}")
    unserved = fleet.unserved(builtin)
    print(f"{len(builtin)} kinds are built in (client-go {library}).")
    for (group, kind), apps in sorted(unserved.items()):
        print(
            f"  UNSERVED   {kind} ({group or 'core'}) <- {', '.join(sorted({a for a, _ in apps}))}"
        )
    waves = read_catalog(APPSET_DIR).appset_waves
    class_problems, class_lines = priority_class_problems(uses, missing, waves)
    print("PriorityClasses, each created before the pods that name it:")
    for line in class_lines:
        print(line)
    problems = edge_drift(derived, recorded) + unserved_problems(unserved, builtin)
    problems += class_problems
    if problems:
        print(f"\n{len(problems)} finding(s) in what the fleet renders:", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1
    print(
        "\nEvery CRD edge the fleet renders is in CRD_PRECEDENCE, every recorded edge renders, "
        "every kind rendered is built in or installed by an Application, and every "
        "PriorityClass a pod names is created before it."
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument(
        "--rendered",
        action="store_true",
        help="derive the CRD edges from the fleet's renders and compare them with CRD_PRECEDENCE, "
        "fail a rendered kind that is neither built in nor installed, and fail a PriorityClass "
        "a rendered pod names that is not created before it (needs the chart cache, helm, "
        "kustomize and Go)",
    )
    args = ap.parse_args(argv)
    return check_rendered() if args.rendered else check_offline()


if __name__ == "__main__":
    sys.exit(main())
