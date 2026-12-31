"""dashboard_roots.py — the dashboards roots, and the clusters each one lands on.

Every Grafana CR this catalog ships reaches a cluster through
applicationsets/dashboards.yaml, which carries one generator per kustomize
root. dashboards/base goes to every full-tier cluster. A system that runs on
some clusters only keeps its boards and alert rule groups in a root delivered
just there: dashboards/hub to the hub, dashboards/agent-platform where
eks-agent-platform is enabled, dashboards/falco and dashboards/spokes to every
full-tier cluster but the hub, and dashboards/velero and dashboards/opencost
where those run. So a system's absent() page cannot fire on a cluster that does
not run it, and check-dashboard-placement.py holds each root to the systems its
objects read.

That ends "every rule reaches every full-tier cluster", which three gates were
written on. check-alert-coverage.py, check-alert-severity-routes.py and
check-burn-rate-budgets.py each read dashboards/base/alerting alone. They read
the roots from here instead. A rule is checked whichever root holds it. What it
relies on from another root, the routing tree that delivers it or the panel its
objective is read from, must reach every cluster the rule's own root reaches
(Root.reaches_wherever).

The roots are the ApplicationSet's, expanded the way the other gates expand an
ApplicationSet's sources: render-addons.generators_of for where each lands, and
check-directory-manifest-size.expand for the path it renders from. A root added
there is a root every one of the three reads. The severity-route gate fails an
alerting object a root renders from outside its alerting directory, the one
place all three look for rules.

Where a root lands is its generator's cluster selector read whole, the way
Kubernetes reads a label selector: every matchLabels entry and every
matchExpressions entry is a requirement, and a cluster takes the root when it
meets them all. The gates reading render-addons.generator_placements leave
matchExpressions out, which is safe for the question they ask, whether two
Applications can share a cluster. It is not safe for this one. Read without its
`environment NotIn [hub]`, a root would look able to reach the hub, and a rule
relying on it there would pass.

And every kustomize root under dashboards/ is held to the ApplicationSet the
other way. Delete a generator, and its root reaches no cluster while every gate
reading the roots reads one fewer and still passes: with the hub's generator
gone, the severity-route gate stopped reading the portal's and the vend
pipeline's rule groups and passed, and their objectives reached no cluster. So
a root in the tree that no generator delivers is refused with the rest.

Loading this module also teaches PyYAML's safe loader to read a plain `=` as
Kubernetes does, for the gates that read a root's render.

A tree this cannot read, such as an ApplicationSet that is not there, a root it
names that is not a directory, a root two generators place differently, or a
matchExpressions entry Kubernetes would not read, stops the gate with
CANNOT_RUN. Each reading below is about where a root lands, and a guess would
make every verdict built on it one.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import ModuleType
from typing import NamedTuple, NoReturn

import gatelib
import yaml

# kustomize writes a routing matcher's `=` unquoted. YAML 1.1 gives a plain `=`
# a tag of its own, which PyYAML's safe loader has no constructor for and stops
# at; the API server's decoder reads the string "=".
yaml.SafeLoader.add_constructor(
    "tag:yaml.org,2002:value",
    # The value tag only ever makes a ScalarNode, which PyYAML's stub does not say.
    lambda loader, node: loader.construct_scalar(node),  # type: ignore[arg-type]
)

ROOT = pathlib.Path(__file__).resolve().parent.parent
APPSET = ROOT / "applicationsets" / "dashboards.yaml"

# The operators a matchExpressions entry may name. In and NotIn take one value
# or more, and Exists and DoesNotExist none (k8s.io/apimachinery's
# ValidateLabelSelectorRequirement).
LISTING = ("In", "NotIn")
OPERATORS = (*LISTING, "Exists", "DoesNotExist")


def _load(name: str, file: str) -> ModuleType:
    """A sibling gate, loaded by path: its file name is hyphenated."""
    path = pathlib.Path(__file__).resolve().parent / file
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader, f"{path} is not loadable as a module"
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # a dataclass resolves its annotations here
    spec.loader.exec_module(module)
    return module


ra = _load("render_addons", "render-addons.py")
dms = _load("check_directory_manifest_size", "check-directory-manifest-size.py")


def relative(path: pathlib.Path) -> str:
    """`path` relative to the repository when it is inside it, else as given."""
    try:
        return str(path.relative_to(ROOT))
    except ValueError:
        return str(path)


@dataclass(frozen=True)
class Values:
    """The values a selector lets one cluster label take.

    `listed` alone, or every value but `listed` when `excluded`, and in either
    case a cluster without the label as well when `absent`. The default is no
    requirement at all: any value, or none.
    """

    listed: frozenset[str] = frozenset()
    excluded: bool = True
    absent: bool = True

    def meet(self, other: Values) -> Values:
        """The values both let the label take."""
        absent = self.absent and other.absent
        if self.excluded and other.excluded:
            return Values(self.listed | other.listed, True, absent)
        if self.excluded:
            return Values(other.listed - self.listed, False, absent)
        if other.excluded:
            return Values(self.listed - other.listed, False, absent)
        return Values(self.listed & other.listed, False, absent)

    def within(self, other: Values) -> bool:
        """Whether `other` lets the label take every value this does."""
        if self.absent and not other.absent:
            return False
        if self.excluded:
            # Every value but a finite few, which only another such set holds.
            return other.excluded and other.listed <= self.listed
        if other.excluded:
            return not self.listed & other.listed
        return self.listed <= other.listed

    @property
    def empty(self) -> bool:
        """Whether no cluster meets it: no value allowed, and the label required."""
        return not (self.listed or self.excluded or self.absent)


class Requirement(NamedTuple):
    """One matchExpressions entry, as Kubernetes reads it."""

    key: str
    operator: str
    values: tuple[str, ...] = ()

    def allows(self) -> Values:
        """What it lets the label take: NotIn and DoesNotExist hold for a
        cluster without the label, In and Exists do not (labels.Requirement)."""
        listed = frozenset(self.values)
        return {
            "In": Values(listed, excluded=False, absent=False),
            "NotIn": Values(listed),
            "Exists": Values(absent=False),
            "DoesNotExist": Values(excluded=False),
        }[self.operator]

    def negated(self) -> Requirement:
        """The requirement a cluster meets exactly when it does not meet this."""
        opposite = {
            "In": "NotIn",
            "NotIn": "In",
            "Exists": "DoesNotExist",
            "DoesNotExist": "Exists",
        }
        return self._replace(operator=opposite[self.operator])

    def __str__(self) -> str:
        """As a label selector string spells it."""
        listed = ",".join(self.values)
        return {
            "In": f"{self.key} in ({listed})",
            "NotIn": f"{self.key} notin ({listed})",
            "Exists": self.key,
            "DoesNotExist": f"!{self.key}",
        }[self.operator]


@dataclass(frozen=True)
class Selector:
    """A generator's cluster selector, read whole: where what it makes lands.

    A cluster meets it when every matchLabels entry and every matchExpressions
    entry holds for it, the way Kubernetes reads a label selector. A Root lands
    by the selector of the generator delivering it, and an Application by the
    selector of the generator making it (check-dashboard-placement.py).
    """

    # The matchLabels, the cluster-Secret marker every generator carries left
    # out (render-addons.generators_of).
    labels: Mapping[str, str] = field(default_factory=dict, hash=False)
    # The matchExpressions, each once, in sorted order.
    expressions: tuple[Requirement, ...] = ()

    def where(self) -> str:
        """The clusters it selects, as the selector names them."""
        named = [f"{k}={v}" for k, v in self.labels.items()] + [str(r) for r in self.expressions]
        return ", ".join(sorted(named)) or "every cluster"

    def allowed(self) -> dict[str, Values]:
        """The values the selector lets each label it names take."""
        out: dict[str, Values] = {}
        written = [(k, Values(frozenset({v}), False, False)) for k, v in self.labels.items()]
        for key, values in written + [(r.key, r.allows()) for r in self.expressions]:
            out[key] = out.get(key, Values()).meet(values)
        return out

    @property
    def empty(self) -> bool:
        """Whether no cluster meets it: it allows some label no value at all."""
        return any(values.empty for values in self.allowed().values())

    def covered_by(self, others: Sequence[Selector]) -> bool:
        """Whether every cluster this selects, at least one of `others` does.

        A cluster the first of them passes over breaks one of its requirements.
        So what the first leaves of this selector is a part for each of those
        requirements, the clusters breaking it, and the others have to cover
        every part between them."""
        if self.empty:
            return True
        if not others:
            return False
        first, rest = others[0], others[1:]
        required = [Requirement(k, "In", (v,)) for k, v in first.labels.items()]
        return all(
            self.meet(Selector({}, (broken.negated(),))).covered_by(rest)
            for broken in (*required, *first.expressions)
        )

    def reaches_wherever(self, other: Selector) -> bool:
        """Whether every cluster `other` selects, this selects as well.

        A cluster meets a selector when every label the selector names takes a
        value the selector allows it, and no requirement ties one label to
        another. So this reaches every cluster `other` does exactly when, for
        each label this selector names, `other` allows it nothing this does not.
        A label only `other` names is one this allows anything, and a selector
        no cluster meets selects nothing, which every selector reaches.
        dashboards/base asks for the full tier, and dashboards/hub for the full
        tier and the hub, so base reaches wherever hub does, and hub does not
        reach wherever base does.
        """
        if other.empty:
            return True
        theirs = other.allowed()
        return all(
            theirs.get(key, Values()).within(values) for key, values in self.allowed().items()
        )

    def meet(self, other: Selector) -> Selector:
        """The clusters both select: one selector making every requirement of both.

        A label the two require different values of becomes an In requirement
        for each value, which no cluster meets."""
        labels = dict(self.labels)
        expressions = set(self.expressions) | set(other.expressions)
        for key, value in other.labels.items():
            if labels.get(key, value) == value:
                labels[key] = value
            else:
                expressions |= {
                    Requirement(key, "In", (labels.pop(key),)),
                    Requirement(key, "In", (value,)),
                }
        return Selector(labels, tuple(sorted(expressions)))


@dataclass(frozen=True)
class Root:
    """A kustomize root the ApplicationSet delivers, and where it lands."""

    path: pathlib.Path
    # The matchLabels of the generator delivering it, the cluster-Secret marker
    # every generator carries left out (render-addons.generators_of).
    labels: Mapping[str, str] = field(default_factory=dict, hash=False)
    # The same generator's matchExpressions, each once, in sorted order.
    expressions: tuple[Requirement, ...] = ()

    @property
    def selector(self) -> Selector:
        """The selector of the generator delivering it."""
        return Selector(self.labels, self.expressions)

    @property
    def alerting(self) -> pathlib.Path:
        """The directory the root keeps its alerting objects in."""
        return self.path / "alerting"

    @property
    def name(self) -> str:
        """The root as a reader names it: its path in the repository."""
        return relative(self.path)

    def where(self) -> str:
        """The clusters it lands on, as the selector names them."""
        return self.selector.where()

    def reaches_wherever(self, other: Root) -> bool:
        """Whether every cluster `other` lands on receives this root as well
        (Selector.reaches_wherever)."""
        return self.selector.reaches_wherever(other.selector)


def refuse(sentence: str) -> NoReturn:
    print(f"Cannot run: {sentence}")
    print("This gate examined nothing, which is not the same as finding nothing.")
    sys.exit(gatelib.CANNOT_RUN)


def requirement(entry: object, appset: pathlib.Path) -> Requirement:
    """A matchExpressions entry, read, or the gate stopped: misread, it moves a root."""
    if isinstance(entry, dict):
        key, operator, values = entry.get("key"), entry.get("operator"), entry.get("values") or []
        if (
            isinstance(key, str)
            and key
            and operator in OPERATORS
            and isinstance(values, list)
            and all(isinstance(v, str) for v in values)
            and bool(values) == (operator in LISTING)
        ):
            return Requirement(key, str(operator), tuple(sorted(set(values))))
    refuse(
        f"{relative(appset)} selects clusters by {entry!r}, which is not a matchExpressions "
        "entry Kubernetes reads."
    )


def roots(appset: pathlib.Path = APPSET) -> list[Root]:
    """Every root the ApplicationSet delivers, in path order, with where it lands."""
    if not appset.is_file():
        refuse(f"{relative(appset)} does not exist, so where the dashboards roots land is unknown.")
    docs = [
        d
        for d in gatelib.read_yaml_all(appset)
        if isinstance(d, dict) and d.get("kind") == "ApplicationSet"
    ]
    if len(docs) != 1:
        refuse(
            f"{relative(appset)} holds {len(docs)} ApplicationSets where one delivers the roots."
        )
    doc = docs[0]
    envs = dms.environments()
    placed: dict[str, set[Root]] = {}
    for src in dms.sources_of(doc):
        if "path" not in src or dms.URL_ANNOTATION not in str(src.get("repoURL", "")):
            continue
        for gen in ra.generators_of(doc):
            expressions = tuple(sorted({requirement(entry, appset) for entry in gen.expressions}))
            for expanded in dms.expand(str(src["path"]), gen.elements, envs):
                placed.setdefault(expanded, set()).add(
                    Root(ROOT / expanded, dict(gen.labels), expressions)
                )
    out: list[Root] = []
    for path in sorted(placed):
        if "{{" in path or not (ROOT / path).is_dir():
            refuse(f"{relative(appset)} delivers {path}, which is not a directory in this tree.")
        if len(placed[path]) > 1:
            named = " | ".join(sorted(root.where() for root in placed[path]))
            refuse(
                f"{path} is deployed through generators that select different clusters "
                f"({named}), and a root here is placed by one selector. Read as any one of "
                "them, it would hide the clusters the others reach."
            )
        out.extend(placed[path])
    if not out:
        refuse(f"{relative(appset)} delivers no kustomize root from this repository.")
    delivered = {root.path for root in out}
    for kustomization in sorted((ROOT / "dashboards").glob("*/kustomization.yaml")):
        if kustomization.parent not in delivered:
            refuse(
                f"{relative(kustomization.parent)} is a kustomize root no generator in "
                f"{relative(appset)} delivers, so what it holds reaches no cluster, and "
                f"every gate reading the roots would pass without it."
            )
    return out
