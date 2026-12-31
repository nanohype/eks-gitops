#!/usr/bin/env python3
"""Every rendered policy overlay is a policy Kyverno will actually accept.

The other Kyverno gates in this repo check what a policy DOES. `kyverno test`
proves each policy passes a compliant resource and fails a violating one, and
check-policy-admission.py proves the fleet is admissible against the Deny
tier. Neither asks the prior question: will the API server accept this
policy at all?

Kyverno enforces semantic rules that no JSON schema encodes and no behavioural
test reaches. One example, from the legacy ClusterPolicy verifyImages rule this
catalog once carried:

    spec.rules[0].verifyImages[0].mutateDigest: Invalid value: true:
    mutateDigest must be set to false for 'Audit' failure action

A policy carrying that combination rendered clean through kustomize, passed
kubeconform (the schema permits both fields independently), and passed
`kyverno test` — which loads the policy in a context that does not run this
validation. It then failed to apply on every cluster whose overlay was Audit. A
CEL expression that does not compile is the same class of defect for the
policy kinds the catalog ships now. A
policy Kyverno cannot load at all fails the same way and is quieter still:
`kyverno apply` drops it and reports `error: 0`. The policy-admission gate
renders only the groups in its POLICY_GROUPS, so an invalid overlay of any
other group never reaches it.

So this renders EVERY policy overlay — every group, every environment — and runs
each through Kyverno's own validation. An overlay the API server would reject
fails the build instead of the sync.

A legacy kyverno.io policy kind is refused outright. Kyverno 1.20 no longer
executes one and its API server refuses to create or update one, so an overlay
that renders one installs nothing, or blocks the chart upgrade; the CLI's own
refusal is not relied on, so the check holds offline.

It also asserts what Kyverno itself will not: every rendered
ImageValidatingPolicy, in every environment, pins the digest it verified
(`mutateDigest: true`) and refuses an image that reaches validation unpinned
(`verifyDigest: true`). Either set false is valid Kyverno, so nothing above
catches it, and it reopens the window between admission resolving a tag and the
kubelet resolving it again. An overlay can patch either field, so this reads the
rendered overlays rather than the base.

And it holds every policy file to those overlays. A cluster runs what a
kustomization lists, so a policy file left off the list is one no cluster runs,
and nothing above says so: the overlay builds, Kyverno accepts the policies that
are left, and the suites read the file itself. kustomize can name the file that
each object it renders came from, so this asks it, overlay by overlay, and fails
a file whose policy is not rendered for an environment it is for: every one, or
the environment whose overlay directory the file is in.
"""

from __future__ import annotations

import collections
import os
import pathlib
import re
import sys

import gatelib
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Seconds a child process may run before the gate gives up on it. A subprocess
# with no deadline turns an unreachable registry into a job that hangs until the
# CI runner's own ceiling, with no diagnostic naming the command that stalled.
# NETWORK_TIMEOUT covers commands that resolve a remote chart or registry;
# LOCAL_TIMEOUT covers commands that only read the working tree.
LOCAL_TIMEOUT = 120
POLICIES = ROOT / "policies" / "kyverno"
ENVS = ("development", "staging", "production")

# The files a policy group keeps its policies in, by suffix.
MANIFESTS = {".yaml", ".yml", ".json"}

# A syntactically trivial Pod. The point is to make Kyverno load and validate the
# policy, not to test behaviour — behaviour is kyverno test's job. Any resource
# will do; this one is chosen to be uninteresting to every rule.
PROBE = """apiVersion: v1
kind: Pod
metadata:
  name: policy-validity-probe
  namespace: default
spec:
  containers:
    - name: c
      image: public.ecr.aws/docker/library/busybox:1.36
"""

failures: list[str] = []

# The kyverno.io kinds Kyverno 1.20 removed execution of. Their API is still
# served for read, list, export and delete, so they remain parseable and
# removable, but a create or update is refused.
LEGACY_GROUP = "kyverno.io"
LEGACY_KINDS = {
    "ClusterPolicy",
    "Policy",
    "CleanupPolicy",
    "ClusterCleanupPolicy",
    "PolicyException",
}
# The API of the kinds that replaced them.
CEL_GROUP = "policies.kyverno.io"

# The strings Kyverno prints when it refuses a policy. kyverno apply exits 0
# over each. "failed to compile policy" is a CEL expression that does not
# compile; it happens to carry "Invalid value" today, which is not a contract.
REJECTIONS = ("policy validation error", "Invalid value", "failed to compile policy")


# Kinds Kyverno reports as one "policy rule" each in `kyverno apply`'s load
# count, because they carry no `rules` list of their own.
CEL_POLICY_KINDS = {
    "ValidatingPolicy",
    "NamespacedValidatingPolicy",
    "ImageValidatingPolicy",
    "NamespacedImageValidatingPolicy",
    "MutatingPolicy",
    "NamespacedMutatingPolicy",
    "GeneratingPolicy",
    "NamespacedGeneratingPolicy",
    "DeletingPolicy",
    "NamespacedDeletingPolicy",
}


def _check_pins_digest(rel, rendered: str) -> None:
    """Every ImageValidatingPolicy pins and requires the digest it verified.

    The CRD defaults both fields to true, so an absent field reads as true here
    the way the API server reads it.
    """
    import yaml as _yaml

    for doc in _yaml.safe_load_all(rendered):
        if not doc or doc.get("kind") != "ImageValidatingPolicy":
            continue
        name = doc["metadata"]["name"]
        cfg = (doc.get("spec") or {}).get("validationConfigurations") or {}
        for field, why in (
            ("mutateDigest", "admission verifies a tag and the kubelet resolves it again at pull"),
            (
                "verifyDigest",
                "an image whose pin did not happen reaches validation and passes on its tag",
            ),
        ):
            if cfg.get(field, True) is not True:
                failures.append(
                    f"{rel}: ImageValidatingPolicy {name} sets {field} {cfg.get(field)!r}. "
                    f"Valid Kyverno, and {why} — the window this policy exists to close."
                )


def rules_in(rendered: str) -> int:
    """Policy rules in a rendered overlay, counted the way `kyverno apply` does.

    Each CEL policy kind contributes one. A legacy kind contributes nothing —
    Kyverno 1.20 will not load one — and is refused by legacy_policies instead.

    Parsed, not matched. Counting `- name:` by indentation returned 0 against
    the real render — the depth differs from the source files — so the guard
    that depended on it never fired and the gate kept reporting success while
    kyverno was silently discarding a policy. A detector that reports zero is a
    claim about the detector.
    """
    total = 0
    for doc in yaml.safe_load_all(rendered):
        if not isinstance(doc, dict):
            continue
        if doc.get("kind") in CEL_POLICY_KINDS:
            total += 1
    return total


def legacy_policies(rendered: str) -> list[str]:
    """`Kind/name` of every legacy kyverno.io policy kind in a render."""
    found = []
    for doc in yaml.safe_load_all(rendered):
        if not isinstance(doc, dict) or doc.get("kind") not in LEGACY_KINDS:
            continue
        group, _, _ = str(doc.get("apiVersion", "")).rpartition("/")
        if group != LEGACY_GROUP:
            continue
        found.append(f"{doc['kind']}/{(doc.get('metadata') or {}).get('name', '?')}")
    return found


def policies_in(node: object) -> list[dict]:
    """Every object of Kyverno's two policy APIs in a file's documents, a List's items included."""
    if isinstance(node, list):
        return [policy for item in node for policy in policies_in(item)]
    if not isinstance(node, dict):
        return []
    if "items" in node:
        return policies_in(node["items"])
    group = str(node.get("apiVersion")).partition("/")[0]
    return [node] if group in (CEL_GROUP, LEGACY_GROUP) else []


def policies_by_file(
    overlay: pathlib.Path, scratch: pathlib.Path
) -> collections.Counter[pathlib.Path]:
    """How many policies `overlay` renders from each file, by a build that names the files."""
    wrapper = {
        "resources": [os.path.relpath(overlay, scratch)],
        "buildMetadata": ["originAnnotations"],
    }
    (scratch / "kustomization.yaml").write_text(yaml.safe_dump(wrapper))
    rel = overlay.relative_to(ROOT)
    build = gatelib.run(
        ["kustomize", "build", str(scratch)],
        timeout=LOCAL_TIMEOUT,
        what=f"kustomize build of {rel}, naming the file of each object",
    )
    if build.returncode != 0:
        print(
            f"Cannot run: kustomize builds {rel} but does not name the file of each object "
            f"in it:\n      {build.stderr.strip()[-300:]}"
        )
        sys.exit(gatelib.CANNOT_RUN)
    files: collections.Counter[pathlib.Path] = collections.Counter()
    for policy in policies_in(list(yaml.safe_load_all(build.stdout))):
        annotations = policy["metadata"].get("annotations") or {}
        origin = yaml.safe_load(annotations.get("config.kubernetes.io/origin", "{}"))
        files[pathlib.Path(os.path.normpath(scratch / origin.get("path", "")))] += 1
    return files


def _check_delivered(overlays: list[pathlib.Path], scratch: pathlib.Path) -> int:
    """Every file's policies are rendered from it, for every environment it is for.

    Returns the number of policy files, the suite's fixtures not among them.
    """
    rendered: dict[str, collections.Counter[pathlib.Path]]
    rendered = {env: collections.Counter() for env in ENVS}
    for overlay in overlays:
        if overlay.name in ENVS:
            rendered[overlay.name] += policies_by_file(overlay, scratch)
    policy_files = 0
    for path in sorted(p for p in POLICIES.rglob("*") if p.suffix in MANIFESTS):
        rel = path.relative_to(ROOT)
        if gatelib.is_kyverno_fixture(rel):
            continue
        docs = gatelib.read_yaml_all(path)
        if not any(docs):
            failures.append(
                f"{rel}: this file holds nothing, so no cluster gets a policy from it, and "
                f"kustomize builds all the same. Restore the policy, or delete the file "
                f"and its entry in the kustomization."
            )
        held = len(policies_in(docs))
        if not held:
            continue
        policy_files += 1
        # A file kept in one environment's overlay is for that environment alone.
        own = [o.name for o in overlays if o.name in ENVS and path.is_relative_to(o)]
        without = [env for env in own or ENVS if rendered[env][path] < held]
        if without:
            what = "the policy" if held == 1 else f"all {held} policies"
            failures.append(
                f"{rel}: the overlays for {', '.join(without)} do not render {what} in this "
                f"file, so no cluster there runs what is left out. An overlay renders what its "
                f"kustomizations list under `resources`, unless a patch takes it out. List a "
                f"policy for every environment in its group's base, which each overlay takes "
                f"in whole, and one for some environments alone in their overlay directories. "
                f"Write a patch inline in the kustomization."
            )
    if not policy_files:
        failures.append(
            "found no policy file under policies/kyverno/ — refusing to report that every "
            "one is rendered over an empty set."
        )
    return policy_files


def main() -> int:
    gatelib.require("kustomize", "kyverno")
    import tempfile

    overlays = sorted(
        p
        for p in POLICIES.glob("*/overlays/*")
        if p.is_dir() and (p / "kustomization.yaml").exists()
    )
    if not overlays:
        print(
            "FAIL  found no policy overlays under policies/kyverno/*/overlays/ — "
            "refusing to report validity over an empty set."
        )
        return 1

    groups = sorted(POLICIES.glob("*/overlays"))
    missing = [group / env for group in groups for env in ENVS if group / env not in overlays]
    if missing:
        print(
            f"FAIL  no kustomization.yaml in "
            f"{', '.join(str(p.relative_to(ROOT)) for p in missing)} — "
            f"a policy group that renders in only some environments would go unchecked."
        )
        return 1

    with tempfile.TemporaryDirectory() as td:
        probe = pathlib.Path(td) / "probe.yaml"
        probe.write_text(PROBE)

        for overlay in overlays:
            rel = overlay.relative_to(ROOT)
            build = gatelib.run(
                ["kustomize", "build", str(overlay)],
                timeout=LOCAL_TIMEOUT,
                what=f"kustomize build of {rel}",
            )
            if build.returncode != 0:
                failures.append(
                    f"{rel}: kustomize build failed:\n      {build.stderr.strip()[:300]}"
                )
                continue
            if not build.stdout.strip():
                failures.append(
                    f"{rel}: rendered to nothing — an empty overlay cannot be validated, "
                    f"and would silently install no policy."
                )
                continue

            legacy = legacy_policies(build.stdout)
            if legacy:
                failures.append(
                    f"{rel}: renders legacy kyverno.io policy kind(s) {', '.join(legacy)}. "
                    f"Kyverno v1.20 removed execution of legacy kyverno.io policy types "
                    f"and no longer accepts create or update requests for them — migrate "
                    f"to ValidatingPolicy, MutatingPolicy, GeneratingPolicy or "
                    f"ImageValidatingPolicy (policies.kyverno.io)."
                )
                continue

            rendered = pathlib.Path(td) / f"{overlay.parent.parent.name}-{overlay.name}.yaml"
            rendered.write_text(build.stdout)

            run = gatelib.run(
                ["kyverno", "apply", str(rendered), "--resource", str(probe)],
                timeout=LOCAL_TIMEOUT,
                what=f"kyverno apply over {rel}",
            )
            combined = run.stdout + run.stderr

            # ANTI-VACUITY. kyverno silently ignores a document it does not
            # recognise as a policy, so a rendered file whose apiVersion or
            # structure it rejects contributes nothing and the run still reports
            # `error: 0`. Demonstrated: rewriting apiVersion to kyverno.io/vBOGUS
            # left this gate printing "every one accepted by Kyverno".
            #
            # The load count is the signal. Compare the rules kyverno says it
            # applied against the rules present in the render — if kyverno loaded
            # fewer, it discarded a policy, which is exactly the invalidity this
            # gate exists to catch.
            want_rules = rules_in(build.stdout)
            m = re.search(r"Applying (\d+) policy rule\(s\)", combined)
            if not m:
                failures.append(
                    f"{rel}: kyverno printed no rule count, so nothing establishes "
                    f"that it loaded any policy at all. A run that evaluated nothing "
                    f"reports the same `error: 0` as a clean one."
                )
                continue
            got_rules = int(m.group(1))
            if want_rules and got_rules < want_rules:
                failures.append(
                    f"{rel}: the render carries {want_rules} rule(s) but kyverno "
                    f"loaded only {got_rules} — it discarded a policy it could not "
                    f"parse, and silently reported no error for it."
                )
                continue
            if got_rules == 0:
                failures.append(f"{rel}: kyverno loaded 0 policy rules from this overlay.")
                continue
            # kyverno apply exits 0 even when a policy fails validation; the
            # signal is the error count in the summary and the validation
            # message on stderr. Read both rather than trusting the exit code.
            if any(s in combined for s in REJECTIONS):
                detail = next(
                    (
                        ln.strip()
                        for ln in combined.splitlines()
                        if any(s in ln for s in REJECTIONS)
                    ),
                    "(no detail)",
                )
                failures.append(f"{rel}: Kyverno rejects this policy:\n      {detail[:400]}")
                continue
            if "error: 0" not in combined:
                summary = next(
                    (ln.strip() for ln in combined.splitlines() if ln.startswith("pass:")),
                    combined.strip()[:200],
                )
                failures.append(f"{rel}: kyverno reported errors: {summary}")
                continue

            _check_pins_digest(rel, build.stdout)

        # Only once every overlay passes, so that a broken one is the only finding.
        if not failures:
            policy_files = _check_delivered(overlays, pathlib.Path(td).resolve())

    if failures:
        for f in failures:
            print(f"FAIL  {f}")
        return 1

    print(
        f"policy validity OK: {len(overlays)} rendered overlays "
        f"({len(groups)} groups x {len(ENVS)} environments), "
        f"every one accepted by Kyverno, and {policy_files} policy files, every one "
        f"rendered for each environment it is for"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
