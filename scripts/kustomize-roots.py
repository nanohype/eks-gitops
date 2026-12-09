"""Print the in-tree Kustomize roots every cluster renders alike, derived from the
ApplicationSets.

An in-tree source whose path reads the cluster's environment label renders one
overlay per environment, and `find` over `*/overlays/<env>/` reaches each of
them. A source whose path reads no environment is one root every cluster renders
the same way, such as dashboards/base, and nothing in the tree marks it as one.
CI's validate job, the diff workflow and the Taskfile each kept a list of them
by hand, and `task render` rendered none. This derives the list instead, the way
the directory-source and render-determinism gates expand an in-tree source:
check-directory-manifest-size.expand over every list element the source's
ApplicationSet carries, classified as Argo CD classifies the directory.

Prints one path per line, relative to the repository root. A root an
ApplicationSet names that is not a directory here is a finding, and the run
exits 1 naming it. A run that derives no root at all exits 2: a caller rendering
nothing would otherwise pass.

    python3 scripts/kustomize-roots.py
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
from types import ModuleType

import gatelib

ROOT = pathlib.Path(__file__).resolve().parent.parent
APPSET_DIR = ROOT / "applicationsets"


def _load(name: str, file: str) -> ModuleType:
    """A sibling script, loaded by path: its file name is hyphenated."""
    path = pathlib.Path(__file__).resolve().parent / file
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader, f"{path} is not loadable as a module"
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # a dataclass resolves its annotations here
    spec.loader.exec_module(module)
    return module


ra = _load("render_addons", "render-addons.py")
dms = _load("check_directory_manifest_size", "check-directory-manifest-size.py")


def roots(appset_dir: pathlib.Path = APPSET_DIR) -> tuple[list[str], list[str]]:
    """(every in-tree Kustomize root whose path reads no environment, why each
    path an ApplicationSet names for one cannot be read as a directory here)."""
    found: set[str] = set()
    missing: set[str] = set()
    for appset in sorted(appset_dir.glob("*.yaml")):
        for doc in gatelib.read_yaml_all(appset):
            if not isinstance(doc, dict) or doc.get("kind") != "ApplicationSet":
                continue
            for src in dms.sources_of(doc):
                # A chart source renders through render-addons.py, a `ref` source
                # only lends its files to one, and a source in another repository
                # is not this tree's to render.
                if "path" not in src or dms.URL_ANNOTATION not in str(src.get("repoURL", "")):
                    continue
                # Expanded over no environment, a path that reads the cluster's
                # environment label comes to none: its overlays are the walk's.
                for _, elements in ra.generator_placements(doc):
                    for path in dms.expand(str(src["path"]), elements, []):
                        if "{{" in path:
                            continue
                        local = ROOT / path
                        if not local.is_dir():
                            missing.add(
                                f"{appset.name} renders `{path}`, which is not a directory here"
                            )
                        elif (dms.explicit_type(src) or dms.discovered_type(local)) == "Kustomize":
                            found.add(path)
    return sorted(found), sorted(missing)


def main() -> int:
    found, missing = roots()
    for line in missing:
        print(line, file=sys.stderr)
    if missing:
        return 1
    if not found:
        print(
            f"Cannot run: no ApplicationSet under {APPSET_DIR} renders an in-tree "
            f"Kustomize root that reads no environment, so a caller would render none.",
            file=sys.stderr,
        )
        return gatelib.CANNOT_RUN
    print("\n".join(found))
    return 0


if __name__ == "__main__":
    sys.exit(main())
