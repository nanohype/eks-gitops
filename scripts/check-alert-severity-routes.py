#!/usr/bin/env python3
"""Every label a rule routes on selects a route that exists.

WHY THIS EXISTS

A rule labelled `severity: page` is asking for a human to be woken. Grafana
keeps that promise by matching the label against a notification policy tree and
delivering to the receiver the matching route names. With no matching route the
alert falls to the tree's root, and with no tree at all it falls to the
workspace default policy and its empty default contact point.

Nothing else in this repository can see that. kubeconform SKIPs the
grafana.integreatly.org CRDs, the rules and the policy are separate documents
that never reference each other by name, and an alert that reaches nobody looks
exactly like an alert that has not fired. The signal arrives at the moment
nobody is watching a dashboard, which is the moment the delivery path is the
only thing there is.

WHAT IT CHECKS

Every matcher in the tree is one Grafana reads: an `object_matchers` entry of
[label, operator, value]. Grafana applies a tree whole or refuses it whole, and
refused, every alert goes to the workspace default policy. The CRD also takes
`matchers`, which grafana-operator sends as objects and Grafana's API reads as
strings, so a tree with one is refused, and it passes the CRD and every render.

The keys come from the POLICY, not from a list here. Whatever label keys the
routes match on are the keys that make a claim about delivery, so:

  * every value a rule carries for one of those keys matches a route for that
    key — an unrouted value falls to the root receiver, which is the bucket
    this gate exists to keep things out of;
  * every rule carries every key the policy routes on, because a rule missing
    one lands in the same bucket by a different path;
  * every receiver a route names is a contact point this catalog declares, in
    both directions — a route to a receiver nobody declares delivers nothing,
    and a contact point no route names is a destination that will not be
    reached by anything and rots the way an unread exemption does.

  * every alerting object a root's alerting directory holds is one that root
    renders, and every one it renders is one that directory holds, whether or
    not the root has one. `resources` is an explicit list, so a routing tree can
    stop shipping without moving: the files still describe complete delivery and
    the cluster gets rule groups labelled for a pager and nothing to match them
    against. The list can also name a rule group beside a root's boards, where
    no alert gate looks.

  * every root holding a rule group lands only where the routing tree's root
    lands, and every contact point's root lands wherever the routing tree's
    does. The roots are applicationsets/dashboards.yaml's, and they do not all
    land on the same clusters (dashboard_roots). A rule group on a cluster
    without the tree selects the workspace default policy, and a route to a
    contact point that cluster lacks delivers nothing.

Derived rather than listed, so a new severity value, a new routing key or a
renamed contact point is caught by this gate rather than by an incident.

WHAT IT DOES NOT CHECK

Two facts about systems outside this repository, both of which must also hold
before a page is delivered, and neither of which is readable from this tree:

  * whether Amazon Managed Grafana ACCEPTS the contact point. A workspace
    enumerates the destination types it will create in its own configuration,
    and that configuration is the landing-zone managed-monitoring component's.
  * whether the credential each receiver reads is seeded. The contact points
    take theirs from a Secret an ExternalSecret materialises out of Secrets
    Manager, and what is in Secrets Manager is not in this repository.

So this asserts that the CATALOG routes every urgency it claims, which is the
half that lives here. A green run is not an assertion that a page arrived.
"""

from __future__ import annotations

import pathlib
import sys

import dashboard_roots
import gatelib
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
# The bound on the kustomize build this gate reads its corpus from. A build that
# runs it out produced nothing to read, so it is CANNOT_RUN (gatelib.run).
RENDER_TIMEOUT = 300

RULE_GROUP = "GrafanaAlertRuleGroup"
POLICY = "GrafanaNotificationPolicy"
CONTACT_POINT = "GrafanaContactPoint"
ALERTING_KINDS = (RULE_GROUP, POLICY, CONTACT_POINT)

# The operators a matcher may carry, as Grafana's API reads them.
EQUAL = "="
OPERATORS = (EQUAL, "!=", "=~", "!~")


def under_root(path: pathlib.Path) -> str:
    """`path` relative to the repository when it is inside it, else as given.

    Not `relative_to` alone: it RAISES for a path outside the root, and the one
    place this is called from is a refusal about a directory that is missing.
    A refusal that crashes while composing its own message exits with a
    traceback and the status of a rejection, which is the reading this gate's
    exit codes exist to keep apart.
    """
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


def documents(directory: pathlib.Path) -> list[tuple[pathlib.Path, dict]]:
    """Every YAML document under `directory`, with the file it came from.

    The file is carried because a finding has to name one: these are eight
    files of near-identical shape and "a rule is unrouted" is not actionable
    without saying which.
    """
    if not directory.is_dir():
        print(
            f"Cannot run: {under_root(directory)} does not exist, so the "
            f"alert rules whose routing this gate checks are not there at all."
        )
        print("This gate examined nothing, which is not the same as finding nothing.")
        sys.exit(gatelib.CANNOT_RUN)
    out = []
    for path in sorted(directory.glob("*.yaml")):
        for doc in gatelib.read_yaml_all(path):
            if isinstance(doc, dict):
                out.append((path, doc))
    return out


def shipped(root: pathlib.Path) -> set[tuple[str, str]]:
    """(kind, metadata.name) for every alerting object `root` renders.

    The reading that decides. A file under the alerting directory is a file;
    what a cluster receives is what the kustomization's `resources` list names,
    and that is an explicit list a line can leave. Drop `notification-policy`
    from it and the render carries the rule groups and no routing tree — the
    state this gate exists to refuse — while the file the gate read is still on
    disk and still describes perfect routing.

    Reading only the render would decide correctly and report uselessly: a
    rendered document no longer carries the file it came from, and "a rule is
    unrouted" across near-identical groups is not actionable without one. So
    both readings are taken and disagreement between them is itself a finding.
    """
    gatelib.require("kustomize")
    proc = gatelib.run(
        ["kustomize", "build", str(root)],
        timeout=RENDER_TIMEOUT,
        what=f"kustomize build {under_root(root)}",
    )
    if proc.returncode != 0:
        print(
            f"Cannot run: kustomize build {under_root(root)} failed, so what "
            f"this catalog delivers could not be read. The alerting files on "
            f"disk say nothing about that on their own."
        )
        print(proc.stderr.strip()[:500])
        sys.exit(gatelib.CANNOT_RUN)
    out: set[tuple[str, str]] = set()
    for doc in yaml.safe_load_all(proc.stdout):
        if not isinstance(doc, dict):
            continue
        kind = str(doc.get("kind"))
        if kind not in ALERTING_KINDS:
            continue
        name = str((doc.get("metadata") or {}).get("name"))
        out.add((kind, name))
    return out


def routes_of(route: dict):
    """Every route in the tree, depth first, including the root.

    Recursive because `routes` nests, and a nested route is as much a delivery
    decision as a top-level one.
    """
    yield route
    for child in route.get("routes") or []:
        if isinstance(child, dict):
            yield from routes_of(child)


def is_matcher(entry: object) -> bool:
    """Whether Grafana reads `entry` as [label, operator, value]."""
    return (
        isinstance(entry, list)
        and len(entry) == 3
        and all(isinstance(part, str) for part in entry)
        and entry[1] in OPERATORS
    )


def refused_matchers(tree: dict) -> list[str]:
    """Each matcher in the tree that Grafana's API does not read, as a finding."""
    out = []
    for node in routes_of(tree):
        route = f"the route to '{node.get('receiver')}'"
        if "matchers" in node:
            out.append(
                f"{route} is written with `matchers`, which grafana-operator sends as "
                f"objects and Grafana reads as strings. Write each as an `object_matchers` "
                f"entry, [label, operator, value]."
            )
        for entry in node.get("object_matchers") or []:
            if not is_matcher(entry):
                out.append(
                    f"{route} matches on {entry!r}, which is not three strings, [label, "
                    f"operator, value], with an operator of {', '.join(OPERATORS)}."
                )
    return out


def matcher_pairs(route: dict) -> list[tuple[str, str]]:
    """(label key, value) for every EXACT matcher on one route.

    Regex matchers are excluded rather than guessed at: deciding which rule
    labels a pattern admits means running the pattern, and a gate that reports
    a value as routed because it looked like it might match would be asserting
    the thing it exists to check. A regex route still counts as a route for its
    key — it just cannot vouch for a particular value.
    """
    return [
        (label, value)
        for label, operator, value in route.get("object_matchers") or []
        if operator == EQUAL
    ]


def routing_keys(route: dict) -> set[str]:
    """The label keys the tree makes decisions on, whatever the operator.

    A negated matcher decides too: `service != falco` on the page's route takes
    Falco's pages off it, and names no value it routes.
    """
    return {label for node in routes_of(route) for label, _, _ in node.get("object_matchers") or []}


def rule_labels(doc: dict):
    """(rule title, labels) for every rule in a GrafanaAlertRuleGroup."""
    for rule in (doc.get("spec") or {}).get("rules") or []:
        if not isinstance(rule, dict):
            continue
        labels = rule.get("labels")
        yield (
            str(rule.get("title") or rule.get("uid") or "<unnamed>"),
            labels if isinstance(labels, dict) else {},
        )


def main() -> int:
    every = dashboard_roots.roots()
    roots = [r for r in every if r.alerting.is_dir()]
    if not roots:
        print(
            f"Cannot run: no root {dashboard_roots.relative(dashboard_roots.APPSET)} "
            f"delivers keeps an alerting directory, so the alert rules whose routing "
            f"this gate checks are not there at all."
        )
        print("This gate examined nothing, which is not the same as finding nothing.")
        return gatelib.CANNOT_RUN
    failures: list[str] = []
    held: list[tuple[dashboard_roots.Root, pathlib.Path, dict]] = []
    rendered = 0
    for delivering in every:
        docs = documents(delivering.alerting) if delivering in roots else []
        held += [(delivering, p, d) for p, d in docs]
        # What the directory holds against what the kustomization delivers.
        # Neither reading can stand in for the other: the files carry the routing
        # this gate reasons about and the render carries whether any of it
        # reaches a cluster.
        on_disk = {
            (str(d.get("kind")), str((d.get("metadata") or {}).get("name"))): p
            for p, d in docs
            if str(d.get("kind")) in ALERTING_KINDS
        }
        delivered = shipped(delivering.path)
        rendered += len(delivered)
        for kind, name in sorted(set(on_disk) - delivered):
            failures.append(
                f"{on_disk[(kind, name)].name}: {kind}/{name} is under "
                f"{under_root(delivering.alerting)} and {delivering.name} does not render it, "
                f"so this gate is reading a document no cluster receives. The "
                f"routing it describes is checked here and delivered nowhere."
            )
        for kind, name in sorted(delivered - set(on_disk)):
            failures.append(
                f"{delivering.name} renders {kind}/{name} and no file under "
                f"{under_root(delivering.alerting)} declares it — an alerting object this "
                f"gate never examined is one whose routing nothing here has checked."
            )

    policies = [(r, p, d) for r, p, d in held if d.get("kind") == POLICY]
    contact_points = {
        str((d.get("spec") or {}).get("name") or (d.get("metadata") or {}).get("name")): (r, p)
        for r, p, d in held
        if d.get("kind") == CONTACT_POINT
    }
    rule_groups = [(r, p, d) for r, p, d in held if d.get("kind") == RULE_GROUP]

    if not rule_groups:
        print(
            f"FAIL  no {RULE_GROUP} found under "
            f"{', '.join(under_root(r.alerting) for r in roots)} — this gate "
            f"examined no rule, which reports the same as a catalog whose rules "
            f"are all routed."
        )
        return gatelib.CANNOT_RUN
    if not policies:
        print(
            f"FAIL  {len(rule_groups)} rule group(s) are delivered by no "
            f"{POLICY}. Every label they carry selects the workspace default "
            f"policy and its empty default contact point, so a rule asking to "
            f"page reaches nobody."
        )
        return 1
    if len(policies) > 1:
        print(
            f"FAIL  {len(policies)} {POLICY} resources: "
            f"{', '.join(sorted(str(p.name) for _, p, _ in policies))}. Grafana "
            f"keeps one routing tree per instance, so which of these delivers "
            f"an alert is decided by whichever reconciled last."
        )
        return 1

    policy_root, _, policy = policies[0]
    root = (policy.get("spec") or {}).get("route") or {}
    refused = refused_matchers(root)
    if refused:
        print(
            f"FAIL  Grafana refuses the {POLICY} over {len(refused)} matcher(s) and applies "
            f"none of it, so every alert goes to the workspace default policy and its "
            f"empty default contact point:\n"
        )
        for f in refused:
            print(f"  {f}")
        return 1
    keys = routing_keys(root)
    if not keys:
        print(
            f"FAIL  the {POLICY} matches on no label at all, so every alert "
            f"takes the root route and the severities the rules carry decide "
            f"nothing."
        )
        return 1

    # Which values each key can be routed to, and which receivers are reachable.
    routed: dict[str, set[str]] = {k: set() for k in keys}
    receivers = {str(node.get("receiver")) for node in routes_of(root) if node.get("receiver")}
    reached: set[str] = set()
    for node in routes_of(root):
        pairs = matcher_pairs(node)
        for key, value in pairs:
            routed.setdefault(key, set()).add(value)
        if pairs and node.get("receiver"):
            reached.add(str(node["receiver"]))

    for receiver in sorted(receivers):
        if receiver not in contact_points:
            failures.append(
                f"the notification policy routes to receiver '{receiver}' and no "
                f"{CONTACT_POINT} in this catalog declares it — Grafana has "
                f"nowhere to deliver what that route matches."
            )
    for name in sorted(contact_points):
        if name not in receivers:
            failures.append(
                f"{contact_points[name][1].name} declares the contact point '{name}' "
                f"and no route in the notification policy names it — a "
                f"destination nothing reaches is one nobody re-reads."
            )

    # Where each lands. The tree a rule's labels are matched against is the one
    # on the cluster the rule is on, so a root holding rules has to land only
    # where the tree's root lands, and a contact point wherever the tree does.
    for group_root in sorted({r for r, _, _ in rule_groups}, key=lambda r: r.name):
        if not policy_root.reaches_wherever(group_root):
            failures.append(
                f"{group_root.name} delivers rule groups where {group_root.where()}, "
                f"and the {POLICY} comes from {policy_root.name}, which lands only "
                f"where {policy_root.where()}. On a cluster with the first and not "
                f"the second, every label those rules carry selects the workspace "
                f"default policy and its empty default contact point."
            )
    for name, (point_root, path) in sorted(contact_points.items()):
        if not point_root.reaches_wherever(policy_root):
            failures.append(
                f"{path.name} declares the contact point '{name}' in {point_root.name}, "
                f"which lands only where {point_root.where()}, and the {POLICY} "
                f"routing to it lands where {policy_root.where()}. Where the policy is "
                f"and the contact point is not, that route delivers nothing."
            )

    for _, path, doc in rule_groups:
        group = (doc.get("metadata") or {}).get("name", path.name)
        for title, labels in rule_labels(doc):
            for key in sorted(keys):
                value = labels.get(key)
                if value is None:
                    failures.append(
                        f"{path.name}: {group}/{title} carries no '{key}' label and "
                        f"the notification policy routes on it, so this rule takes "
                        f"the root route whatever it is asking for."
                    )
                elif str(value) not in routed.get(key, set()):
                    failures.append(
                        f"{path.name}: {group}/{title} is labelled {key}={value} and "
                        f"no route matches that value — it falls to the root "
                        f"receiver, which is where an unrouted alert goes to be "
                        f"read late or not at all."
                    )

    if failures:
        print(f"{len(failures)} alert-routing problem(s):\n")
        for f in failures:
            print(f"  {f}")
        return 1

    covered = sum(len(v) for v in routed.values())
    print(
        f"✓ every alert rule routes to a declared contact point: "
        f"{sum(len(list(rule_labels(d))) for _, _, d in rule_groups)} rule(s) across "
        f"{len(rule_groups)} group(s), matched on "
        f"{', '.join(sorted(keys))} against {covered} routed value(s) reaching "
        f"{len(contact_points)} contact point(s)"
    )
    print(
        f"  {rendered} alerting object(s) rendered by "
        f"{', '.join(r.name for r in roots)}, each root landing only where the "
        f"routing tree does, and none by the other {len(every) - len(roots)} root(s); what "
        f"AMG accepts and what Secrets Manager holds are outside this repository and "
        f"outside this claim"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
