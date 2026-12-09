"""dashboard_roots.py — the dashboards roots, and the clusters each one lands on.

Every Grafana CR this catalog ships reaches a cluster through
applicationsets/dashboards.yaml, which carries one generator per kustomize
root. dashboards/base goes to every full-tier cluster. A system that runs on
some clusters only keeps its alert rule groups in a root of its own, delivered
just there: dashboards/hub to the hub, and dashboards/agent-platform where
eks-agent-platform is enabled. So a system's absent() page cannot fire on a
cluster that does not run it.

That ends "every rule reaches every full-tier cluster", which three gates were
written on. check-alert-coverage.py, check-alert-severity-routes.py and
check-burn-rate-budgets.py each read dashboards/base/alerting alone. They read
the roots from here instead. A rule is checked whichever root holds it. What it
relies on from another root, the routing tree that delivers it or the panel its
objective is read from, must reach every cluster the rule's own root reaches
(Root.reaches_wherever).

The roots are the ApplicationSet's, expanded the way the other gates expand an
ApplicationSet's sources: render-addons.generator_placements for where each
lands, and check-directory-manifest-size.expand for the path it renders from.
A root added there is a root every one of the three reads.

And every kustomize root under dashboards/ is held to the ApplicationSet the
other way. Delete a generator, and its root reaches no cluster while every gate
reading the roots reads one fewer and still passes: with the hub's generator
gone, the severity-route gate stopped reading the portal's and the vend
pipeline's rule groups and passed, and their objectives reached no cluster. So
a root in the tree that no generator delivers is refused with the rest.

A tree this cannot read, such as an ApplicationSet that is not there, a root it
names that is not a directory, or a root two generators place differently,
stops the gate with CANNOT_RUN. Each reading below is about where a root
lands, and a guess would make every verdict built on it one.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import ModuleType
from typing import NoReturn

import gatelib

ROOT = pathlib.Path(__file__).resolve().parent.parent
APPSET = ROOT / "applicationsets" / "dashboards.yaml"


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
class Root:
    """A kustomize root the ApplicationSet delivers, and where it lands."""

    path: pathlib.Path
    # The matchLabels of the generator delivering it, the cluster-Secret marker
    # every generator carries left out (render-addons.generator_placements).
    labels: Mapping[str, str] = field(default_factory=dict, hash=False)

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
        return ", ".join(f"{k}={v}" for k, v in sorted(self.labels.items())) or "every cluster"

    def reaches_wherever(self, other: Root) -> bool:
        """Whether every cluster `other` lands on receives this root as well.

        A cluster matches a selector when it carries every label the selector
        names. So this root reaches every cluster `other` does exactly when its
        selector asks for nothing that `other`'s does not. dashboards/base asks
        for the full tier, and dashboards/hub for the full tier and the hub, so
        base reaches wherever hub does, and hub does not reach wherever base
        does.
        """
        return set(self.labels.items()) <= set(other.labels.items())


def refuse(sentence: str) -> NoReturn:
    print(f"Cannot run: {sentence}")
    print("This gate examined nothing, which is not the same as finding nothing.")
    sys.exit(gatelib.CANNOT_RUN)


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
    placed: dict[str, list[dict[str, str]]] = {}
    for src in dms.sources_of(doc):
        if "path" not in src or dms.URL_ANNOTATION not in str(src.get("repoURL", "")):
            continue
        for labels, elements in ra.generator_placements(doc):
            for expanded in dms.expand(str(src["path"]), elements, envs):
                placed.setdefault(expanded, []).append(labels)
    out: list[Root] = []
    for path in sorted(placed):
        if "{{" in path or not (ROOT / path).is_dir():
            refuse(f"{relative(appset)} delivers {path}, which is not a directory in this tree.")
        placement = ra.one_placement(path, placed[path])
        if placement.refused:
            refuse(placement.refused)
        out.append(Root(ROOT / path, dict(placement.labels)))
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
