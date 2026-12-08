#!/usr/bin/env python3
"""Node-image gate — every EC2NodeClass the fleet renders boots a pinned
Bottlerocket release, one release per environment, and no environment's release
is newer than the release of the environment before it in the promotion order.

WHY
    An EC2NodeClass names the image Karpenter launches nodes from. With
    `bottlerocket@latest` that image was whatever AWS last published: Karpenter
    re-reads the alias's SSM parameter, and a node whose image the alias no
    longer resolves to has drifted and is replaced. So the node OS of every
    environment moved on the day of a release, all at once, in no commit and
    under no review.

    Pinned, a release reaches a cluster only as a commit. Renovate proposes each
    environment's pin once the release is old enough for that environment
    (renovate.json), and this gate holds the order at every commit: development
    at or ahead of staging, staging at or ahead of production. A pull request
    that moves a later environment past an earlier one fails here until the
    earlier one is at least as new.

    That is an order, not a history. Renovate picks each environment's newest
    release old enough for it, without regard to the others, so a later
    environment can take a release the earlier one went straight past: staging
    moving from v1.71.0 to v1.73.0 while production takes v1.72.0, which then
    runs in production without having run in staging. The release ages, three,
    seven and fourteen days, narrow that window and do not close it. Closing it
    takes a promotion that copies the earlier environment's pin rather than a
    datasource that reads the releases: Renovate reads no other file's pin, and
    a pull request a workflow opens with its own token starts no CI here.

WHAT IS RENDERED
    Every source the render-determinism gate renders, in every environment
    (renderings() in scripts/check-render-determinism.py), so the population is
    every EC2NodeClass a cluster receives rather than the files somebody
    remembered. A source with no per-environment overlay lands in every
    environment.

WHAT IT CHECKS
    Each class selects its image by one term, an alias naming a Bottlerocket
    release: bottlerocket@vMAJOR.MINOR.PATCH, the form Karpenter resolves to that
    release's image (it strips the v; amifamily/bottlerocket.go at v1.15.1).
    `latest`, another family, or an id, name or tag term each select an image
    nothing in this repository moves.

    Within an environment every class names the same release, because a release
    is promoted as one. Across environments the releases are ordered
    development >= staging >= production, and an environment that renders a
    class but has no place in that order is reported rather than skipped.
"""

from __future__ import annotations

import argparse
import importlib.util
import pathlib
import re
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from itertools import pairwise
from types import ModuleType
from typing import Any

import gatelib
import yaml


def _load(name: str, file: str) -> ModuleType:
    """A sibling gate, loaded by path: its file name is hyphenated."""
    path = pathlib.Path(__file__).resolve().parent / file
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader, f"{path} is not loadable as a module"
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # a dataclass resolves its annotations here
    spec.loader.exec_module(module)
    return module


rd = _load("check_render_determinism", "check-render-determinism.py")

KIND = "EC2NodeClass"
# The order a release moves through the environments.
PROMOTION = ("development", "staging", "production")
# How check-render-determinism.kustomize_source names the environment of a
# source with no per-environment overlay: every cluster receives it.
EVERY_ENVIRONMENT = "-"
# A Bottlerocket release as Karpenter's alias names it.
RELEASE = re.compile(r"bottlerocket@v(\d+)\.(\d+)\.(\d+)")

Release = tuple[int, int, int]


@dataclass(frozen=True)
class NodeClass:
    """One EC2NodeClass in one environment, and the source that rendered it."""

    env: str
    name: str
    source: str
    terms: Any  # spec.amiSelectorTerms, as rendered

    def __str__(self) -> str:
        return f"EC2NodeClass {self.name} ({self.source})"


def collect(renderings: Iterable[Any]) -> tuple[list[NodeClass], list[str]]:
    """Every class each environment receives, and what did not render."""
    placed: list[tuple[str, Any, Any]] = []
    failures: list[str] = []
    envs: set[str] = set()
    for r in renderings:
        ok, message, manifest = r.render()
        if not ok:
            failures.append(f"{r.what} ({r.env}) did not render: {message}")
            continue
        envs.add(r.env)
        for doc in yaml.load_all(manifest, Loader=rd.ra._ManifestLoader):
            if isinstance(doc, dict) and doc.get("kind") == KIND:
                placed.append((r.env, r, doc))
    envs.discard(EVERY_ENVIRONMENT)
    classes: list[NodeClass] = []
    for env, r, doc in placed:
        for target in sorted(envs) if env == EVERY_ENVIRONMENT else [env]:
            spec = doc.get("spec") or {}
            name = str((doc.get("metadata") or {}).get("name", "?"))
            classes.append(NodeClass(target, name, r.source, spec.get("amiSelectorTerms")))
    return classes, failures


def release(terms: Any) -> Release | None:
    """The Bottlerocket release a class's terms pin, or None where they pin none."""
    if not isinstance(terms, list) or len(terms) != 1:
        return None
    term = terms[0]
    if not isinstance(term, dict) or set(term) != {"alias"}:
        return None
    m = RELEASE.fullmatch(str(term["alias"]))
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


def named(r: Release) -> str:
    return "v" + ".".join(str(n) for n in r)


def problems(classes: Sequence[NodeClass]) -> list[str]:
    """Every class that pins no release, and every environment out of order."""
    out: list[str] = []
    by_env: dict[str, dict[Release, list[NodeClass]]] = {}
    for c in classes:
        r = release(c.terms)
        if r is None:
            out.append(
                f"{c.env}: {c} selects its image by {c.terms!r}, not by one alias naming a "
                "Bottlerocket release (bottlerocket@vX.Y.Z). An image nothing pins moves "
                "with no commit, and every node launched from the old one is replaced."
            )
            continue
        by_env.setdefault(c.env, {}).setdefault(r, []).append(c)
    for env in sorted(by_env):
        if env not in PROMOTION:
            out.append(
                f"{env} renders an {KIND} but has no place in the promotion order "
                f"({', '.join(PROMOTION)}), so no release can be held to reaching it in turn."
            )
        if len(by_env[env]) > 1:
            runs = "; ".join(
                f"{named(r)} for {', '.join(c.name for c in cs)}"
                for r, cs in sorted(by_env[env].items())
            )
            out.append(
                f"{env} runs more than one Bottlerocket release ({runs}). A release is "
                "promoted as one, so every class in an environment names the same one."
            )
    newest = {env: max(runs) for env, runs in by_env.items()}
    for earlier, later in pairwise(PROMOTION):
        if earlier in newest and later in newest and newest[later] > newest[earlier]:
            out.append(
                f"{later} runs Bottlerocket {named(newest[later])}, ahead of {earlier}'s "
                f"{named(newest[earlier])}. No environment runs a release newer than the "
                f"one before it in the promotion order, so {later} waits until {earlier} "
                f"runs {named(newest[later])} or newer."
            )
    present = {c.env for c in classes}
    for env in PROMOTION:
        if env not in present:
            out.append(
                f"{env} renders no {KIND}, so where a release stands in the promotion "
                "order there cannot be read."
            )
    return out


def check(renderings: Callable[[], Sequence[Any]]) -> int:
    work = renderings()
    classes, failures = collect(work)
    if failures:
        print("Cannot run: these did not render, so their node classes cannot be read:")
        for f in failures:
            print(f"  {f}")
        return gatelib.CANNOT_RUN
    if not classes:
        print(
            f"Cannot run: {len(work)} render(s) held no {KIND}. This catalog launches its "
            "nodes through Karpenter, so the renders read nothing."
        )
        return gatelib.CANNOT_RUN
    print("Node images, per environment:")
    for env in sorted({c.env for c in classes}):
        mine = [c for c in classes if c.env == env]
        pins = sorted({named(r) for c in mine if (r := release(c.terms))})
        print(
            f"  {env}: {', '.join(pins) or 'no pinned release'} "
            f"({', '.join(sorted(c.name for c in mine))})"
        )
    found = problems(classes)
    if found:
        print(f"\n{len(found)} node image problem(s):", file=sys.stderr)
        for p in found:
            print(f"  - {p}", file=sys.stderr)
        return 1
    print(
        f"\nEvery one of the {len(classes)} boots a pinned Bottlerocket release, one per "
        f"environment, ordered {' >= '.join(PROMOTION)}."
    )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    ).parse_args(argv)
    return check(rd.renderings)


if __name__ == "__main__":
    sys.exit(main())
