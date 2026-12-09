"""Shared helpers for the gate scripts.

Small on purpose. The gates are standalone executables and mostly should stay
that way; what belongs here is the handful of things that are wrong in the same
way when each gate does them itself: reading the manifest a gate derives from,
requiring a tool, running one under a bound, walking an ApplicationSet's
generators, telling chart source from a manifest and the Kyverno suite's
fixtures from what the catalog ships, and the exit status that says
a gate could not run, a registry that could not be read or a program that did
not finish among them. Reading a registry is a client rather than a helper, so
it lives beside this file in registry.py, and raises; the status a failed read
earns, and the words that say so, are decided here.

Loading it: `import gatelib`, and `import registry` for the client. Python puts
a script's own directory first on sys.path whichever directory it is run from,
so a gate in scripts/ resolves both by name, and every gate in one process
shares one instance of each. This module imports registry only inside the
functions that read a chart, so a gate that reads none loads no client. A
hyphenated gate is not a module name, so a gate that reuses another —
check-policy-admission.py reading render-addons.py — loads that one by path.
"""

from __future__ import annotations

import json
import pathlib
import shlex
import shutil
import subprocess
import sys
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Any, NoReturn

if TYPE_CHECKING:
    import registry

# Exit code for "this gate could not run", distinct from 1 for "this gate
# rejected the tree". A caller that cannot tell those apart reads a missing
# binary as a finding — which is how a CI job with no kyverno installed reported
# a policy failure, and how a positive-control floor reading only exit status
# scores a crash as a catch.
CANNOT_RUN = 2


def read_yaml_all(path) -> list:
    """Every document in `path`, or exit 2 NAMING the file that will not parse.

    An unguarded `yaml.safe_load_all` raises, which exits non-zero — so by exit
    status alone a malformed manifest is indistinguishable from a gate that
    examined the tree and rejected it. The traceback then names a parser
    internal rather than the file the reader has to fix, and the reader goes
    looking in the wrong place.

    A missing input and a malformed one are also different facts, and they get
    different sentences here: an absent file is not this gate's business to
    invent, a malformed one is a defect somebody introduced.
    """
    import yaml

    path = pathlib.Path(path)
    if not path.is_file():
        print(
            f"Cannot run: {path} does not exist. This gate examined nothing, which "
            f"is not the same as finding nothing."
        )
        sys.exit(CANNOT_RUN)
    try:
        return [d for d in yaml.safe_load_all(path.read_text()) if d is not None]
    except yaml.YAMLError as exc:
        first = str(exc).strip().splitlines()[0] if str(exc).strip() else exc.__class__.__name__
        print(f"Cannot run: {path} is not parseable YAML — {first}")
        print("This gate examined nothing past that file. Fix the manifest and re-run.")
        sys.exit(CANNOT_RUN)


def read_yaml(path):
    """The first document in `path`, or exit 2 naming the file. See read_yaml_all.

    For the gates that read one manifest to derive what they check against — a
    chart pin, an appset's coordinates. An unguarded `read_text()` there raises
    FileNotFoundError, which exits 1: the status this repo uses for "the gate
    rejected the tree". By exit code a reader cannot tell that from a finding,
    and the traceback names a pathlib internal rather than the manifest that is
    missing.
    """
    docs = read_yaml_all(path)
    if not docs:
        print(
            f"Cannot run: {pathlib.Path(path)} holds no YAML document, so the "
            f"coordinates this gate reads from it are unknown."
        )
        sys.exit(CANNOT_RUN)
    return docs[0]


def read_json(path):
    """`path` parsed as JSON, or exit 2 naming the file. See read_yaml_all."""
    path = pathlib.Path(path)
    if not path.is_file():
        print(
            f"Cannot run: {path} does not exist. This gate examined nothing, which "
            f"is not the same as finding nothing."
        )
        sys.exit(CANNOT_RUN)
    try:
        return json.loads(path.read_text())
    except ValueError as exc:
        print(f"Cannot run: {path} is not parseable JSON — {exc}")
        print("This gate examined nothing past that file. Fix it and re-run.")
        sys.exit(CANNOT_RUN)


def require(*tools: str) -> None:
    """Exit 2 unless every named binary is on PATH.

    Without this a gate shelling out to a missing tool raises FileNotFoundError,
    exits non-zero, and prints an interpreter traceback naming the Python
    subprocess machinery rather than the tool nobody installed. The status is
    then indistinguishable from a rejection, and the message points the reader
    at the wrong thing entirely.

    Asserting the precondition converts that into a sentence a reader can act
    on, and into a status a caller can classify.
    """
    missing = [t for t in tools if shutil.which(t) is None]
    if not missing:
        return
    plural = "s" if len(missing) > 1 else ""
    print(f"Cannot run: required tool{plural} not on PATH: {', '.join(missing)}.")
    print("This gate has NOT checked anything — that is different from finding")
    print("nothing. Install the tool(s) and re-run; the versions CI pins are in")
    print("the env block at the top of .github/workflows/ci.yml.")
    sys.exit(CANNOT_RUN)


def run(
    cmd: Sequence[Any], *, timeout: float, what: str, **kwargs: Any
) -> subprocess.CompletedProcess:
    """`subprocess.run` under `timeout`, or exit CANNOT_RUN saying what did not finish.

    Every program a gate runs — a renderer, a scanner, git, a clone — runs
    under a bound. A call that runs out its bound, or that cannot start, has
    produced nothing for the gate to read, so it decided nothing about the tree.
    Left to escape, `subprocess.TimeoutExpired` ends the gate through the
    interpreter's traceback with status 1, the status every gate here gives a
    finding, and a slow network reads as a defect in this repository.

    `what` names the call in the sentence a reader acts on. Output is captured
    as text unless the caller says otherwise, and every other keyword goes to
    `subprocess.run` as given, so a non-zero exit is still the caller's to read.
    """
    argv = [str(part) for part in cmd]
    kwargs.setdefault("capture_output", True)
    kwargs.setdefault("text", True)
    try:
        return subprocess.run(argv, timeout=timeout, **kwargs)
    except subprocess.TimeoutExpired:
        print(f"Cannot run: {what} did not finish within {timeout:g}s: {shlex.join(argv)}")
    except FileNotFoundError as exc:
        print(f"Cannot run: {what} could not start: {exc}")
    print("What it was to produce was not examined, which is not the same as nothing being wrong.")
    sys.exit(CANNOT_RUN)


def cannot_read(what: str, reasons: Iterable[str]) -> int:
    """Say that `what` could not be read from its registry, and return CANNOT_RUN.

    For a read that failed without the registry answering about the pin itself:
    a registry.ChartUnavailable that was not `answered`, or one of
    registry.READ_FAILURES a gate catches itself. Each of `reasons` is one
    failed read. A gate reports such a read through this, and exits with what it
    returns, or with 1 when it has a finding to report as well.
    """
    print(f"Cannot run: {what} could not be read:")
    for reason in reasons:
        print(f"        {reason}")
    print(
        "What could not be read was not examined, which is not the same as nothing "
        "being wrong: an unreachable or rate-limiting registry is a fact about the "
        "network, not about this repo."
    )
    return CANNOT_RUN


def refuse_chart(chart: str, version: str, source: str, exc: registry.ChartUnavailable) -> NoReturn:
    """Exit with the status `exc` earns, saying why: 1 when answered, else CANNOT_RUN."""
    if exc.answered:
        print(f"{chart} {version}: {source} answered, and its answer rules the pin out — {exc}")
        print(
            "A pin that does not resolve to an archive the registry client can verify "
            "is a finding about this repo."
        )
        sys.exit(1)
    sys.exit(cannot_read(f"{chart} {version} from {source}", [str(exc)]))


def chart_archive_or_exit(source: str, chart: str, version: str) -> pathlib.Path:
    """registry.chart_archive, or exit with the status the failure earns.

    1 when the registry answered and its answer rules the pin out — a pin that
    does not resolve to an archive the client can verify is a finding about
    this repository. CANNOT_RUN for every other failure, which says nothing
    about it.
    """
    import registry

    try:
        return registry.chart_archive(source, chart, version)
    except registry.ChartUnavailable as exc:
        refuse_chart(chart, version, source, exc)


def matrix_generators(doc: dict):
    """Every generator an ApplicationSet declares, matrix members flattened.

    A `matrix` combines axes and contributes its inner generators; a bare
    generator contributes itself.
    """
    for gen in (doc.get("spec") or {}).get("generators") or []:
        if not isinstance(gen, dict):
            continue
        if "matrix" in gen:
            for inner in (gen.get("matrix") or {}).get("generators") or []:
                if isinstance(inner, dict):
                    yield inner
        else:
            yield gen


def list_elements(doc: dict) -> list[dict]:
    """Elements of EVERY list generator in `doc`, not the first one found.

    An ApplicationSet may declare more than one — this catalog already ships one
    that does — and each contributes its own Applications. A walker that returns
    on the first match drops the rest, and the failure is invisible from the
    outside: the gate's own count is derived from the same truncated list, so a
    run that examined half the Applications prints the same sentence, and the
    same total, as a run that examined all of them.

    That is the shape a copy of this walk had in two gates at once. It lives here
    so the next gate to need it inherits the fixed one rather than the paragraph
    explaining why the broken one looked fine.
    """
    out: list[dict] = []
    for gen in matrix_generators(doc):
        for el in (gen.get("list") or {}).get("elements") or []:
            if isinstance(el, dict):
                out.append(el)
    return out


def is_helm_template(path) -> bool:
    """True for a file that is Go-template text rather than a YAML manifest.

    Detected STRUCTURALLY, not by a path list and not by catching the parse
    error: a file under a directory named `templates` whose parent holds a
    `Chart.yaml` is chart source, and Helm renders it before anything applies
    it. Every other tracked YAML file in this repo is a manifest or a values
    file and must parse.

    The distinction matters because the alternative — `except YAMLError:
    continue` — silently removes a file from a gate's corpus, and a corpus that
    quietly shrinks reports exactly what a clean one reports. A gate may skip
    what it can justify structurally; it may not skip whatever happens to
    break its parser.
    """
    path = pathlib.Path(path)
    for parent in path.parents:
        if parent.name == "templates" and (parent.parent / "Chart.yaml").is_file():
            return True
    return False


# The Kyverno suite's fixtures: what scripts/kyverno-test.sh runs the admission
# policies against. No ApplicationSet renders this directory.
KYVERNO_FIXTURES = pathlib.PurePosixPath("policies/kyverno/tests")


def is_kyverno_fixture(rel) -> bool:
    """True for a repo-relative path under the Kyverno suite's fixtures.

    A manifest there is an object a policy is tested against, one a tenant might
    write and a policy refuses, not one the catalog ships, so a gate asking what
    the catalog delivers leaves it out here, structurally, rather than by
    whatever its own rule makes of it; the suite's rows hold it instead.
    Compared by path component, so a sibling directory sharing the prefix is
    not one.
    """
    return pathlib.PurePosixPath(pathlib.PurePath(rel).as_posix()).is_relative_to(KYVERNO_FIXTURES)
