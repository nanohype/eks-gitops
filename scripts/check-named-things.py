#!/usr/bin/env python3
"""Every repo path, task target, script and quoted citation named in prose resolves.

Prose that names a thing is a claim about the world. The claim is true when
written and nothing keeps it true, so it decays into a confident false statement
at the first unrelated edit — a reader following a runbook under pressure lands
on a path that no longer exists, and the document that was supposed to help is
the thing that misled them.

Six claims are mechanically checkable, so they are checked here rather than
described:

  * a repo-relative path in a markdown link or in backticks names a file or
    directory that exists
  * `task <target>` names a target the Taskfile defines
  * a `scripts/<name>` reference names a script that exists
  * a quoted citation, a backticked `path:"text"`, names a file that holds the
    text exactly once, with every run of whitespace read as one space
  * the README's directory tree, the fenced drawing under its "Directory
    Structure" heading, names directories, files and globs git tracks, and
    wherever it lists what a directory holds it lists every subdirectory git
    tracks a file under. Its omissions are what went stale: a new addon's
    directory went unlisted while every name the drawing held still resolved
  * AGENTS.md's list of what each addon category holds, a line per directory
    under addons/, names every category and every addon directory git tracks a
    file under, and nothing else. A line in a shape this does not read fails too

A citation by line number fails: `path:12`, `path:12-30`, a link's `#L12`
anchor, and `(:41)` continuing the citation before it. A line number names
whatever the file holds at that line today. Add lines above it and the
citation goes on reading as precise while it names other content, and nothing
about the number can show that. A quote names the content, so it stays true
wherever the content moves within the file and fails when the content changes
or goes. Once, because a quote the file holds twice does not say which place
it means, and a quote short enough to match anywhere verifies nothing.

A bare `:41` continues a citation only where its paragraph has named a file
before it, and it is read as a line of the last file named. With no file named
before it, it is a port. Where a file is named and the number is a port, the
port is written as code, `:8765`, which is not read.

DECLARED ESCAPE SURFACE. Inputs that name a thing and are deliberately not
checked, established by running them rather than by reading the patterns:

  * a path written as bare prose, without backticks or a link. This is the
    narrowing that makes the gate usable — `values.yaml` in this repo's prose is
    a convention, not a path — and it means `see scripts/typo.py` passes.
  * a path inside an HTML comment, which renders to nothing.
  * a quoted citation proves the file holds the text, not that the text bears
    out the sentence citing it. Choosing a quote that carries the claim is the
    author's work; this keeps the quote from going stale under it.
  * a quoted citation of a file whose name starts at no top-level entry and
    ends in no extension a tracked file carries. The path has to look like one
    before the quote is read, because `json:"name"` is a struct tag and
    `name:"foo"` a key and its value.
  * a URL, `#L` anchor or not. It names text on the network rather than in
    this tree: a permalink at a commit names text that cannot move, and one
    at a branch is not read here.
  * in the README's tree, a subdirectory whose name starts with a dot, which
    holds a tool's configuration (.github, .claude); a file beside the files
    the drawing lists; and what a directory holds where the drawing lists
    nothing under it, as it does for docs/ and scripts/.

One half of the same rule is NOT checked here, and a pass says nothing about it:

  * A measurement stated as documentation. "returns an empty list", "four hits",
    "all 34" are claims with no mechanism keeping them true and no syntax
    marking them out. They need a reader.

The count of references examined is printed on every run. A gate that passes
over a corpus it silently stopped matching reads exactly like a clean tree, so
the denominator is stated rather than implied.

Views: markdown link targets and backticked spans are read from the raw text,
because in prose the reference IS the text. Fenced code blocks are excluded —
they carry illustrative paths that deliberately do not exist ("addons/<category>/
<name>/"), which is a different kind of writing.
"""

from __future__ import annotations

import argparse
import fnmatch
import pathlib
import re
import shutil
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from typing import NamedTuple

import gatelib

CANNOT_RUN = gatelib.CANNOT_RUN

ROOT = pathlib.Path(__file__).resolve().parent.parent

# A floor on the corpus. A glob that stops matching reports the same clean
# result as a tree with nothing wrong, so the count is asserted rather than
# inferred from silence.
MIN_DOCS = 15
MIN_REFS = 60
# docs/threat-model.md alone carries more than this. A quote extractor that
# stopped matching would otherwise read as a tree whose citations all hold.
MIN_QUOTES = 20
# The README's directory tree names more paths than this. A drawing the parser
# stopped reading would otherwise read as one whose every entry resolves.
MIN_TREE_PATHS = 40

# The README's directory tree: the fenced block under this heading.
TREE_DOC = "README.md"
TREE_HEADING = "## Directory Structure"
# An entry: the drawing's indentation, four columns a level, the branch, then
# the entry, with any comment after it.
TREE_ENTRY = re.compile(r"(?P<indent>(?:[│ ]   )*)[├└]── (?P<entry>[^\s#]+).*")
# A directory listing its subdirectories: `addons/{cilium,external-dns}/`.
TREE_BRACES = re.compile(r"(?P<dir>[^{}/]+)/\{(?P<children>[^{}]+)\}/")

# AGENTS.md's list of what each addon category holds: under this heading, a
# line per category, naming every addon directory in it, separated by commas,
# with any note after them in parentheses.
ADDON_LIST_DOC = "AGENTS.md"
ADDON_LIST_HEADING = "## What this repo gives you"
ADDON_LINE = re.compile(
    r"- \*\*`addons/(?P<category>[^/`]+)/`\*\* — (?P<addons>[^()]+?)(?: \([^()]*\))?"
)
# An item that opens with a category in any shape, so one that is not an
# ADDON_LINE is reported as it stands. Skipped, it would leave its category
# reading as left out, or pass beside the line that is read.
ADDON_ITEM = re.compile(r"[-*+] \W*addons/(?P<category>[\w.-]+)")

# Placeholder syntax: prose that names a SHAPE rather than a path. Angle
# brackets and template braces are the two spellings this repo uses.
PLACEHOLDER = re.compile(r"[<>{}*]|\.\.\.")


# What counts as a claim about THIS tree, as opposed to prose about a shape.
#
# A bare `values.yaml` in this repo's prose means "the addon's values.yaml" —
# a description of the per-addon contract, true of forty-odd directories and of
# no repo-root path. Treating it as a claim makes the gate disagree with the
# population it guards, and a gate that reports on a different set than the one
# under test is noise that trains readers to ignore it.
#
# So a backticked span is a claim only when it is rooted: it starts at one of
# the repo's own top-level entries. `scripts/check-sync-waves.py` names a file
# and either resolves or does not; `values.yaml` names a convention. Markdown
# link targets are checked whatever they look like, because a link is a claim
# that following it arrives somewhere.
def rooted_prefixes(root: pathlib.Path, tracked: Iterable[pathlib.Path]) -> tuple[str, ...]:
    """Top-level entries of the tree UNDER TEST, not of the tree this file ships in.

    Derived from the passed root. Computed once at import from the module's own
    ROOT, `--root` checked another tree's documents against THIS repo's shape and
    Taskfile — the corpus and the subject were different trees, so a verdict was
    about a mixture of the two. Demonstrated: a target present in a fixture's
    Taskfile was reported missing because the real repo's Taskfile was consulted.
    That direction fails closed; the mirror image, a fixture MISSING something
    this repo has, would have passed falsely.

    Read from the files the tree tracks rather than from a listing of the
    directory. The listing left `.git` out by prefix, which took `.github/` with
    it, so no backticked workflow path was ever checked; and it named
    `rendered/` as an exception, because generated output is on disk on one
    machine and absent on the next. The tracked set is the boundary
    tracked_files() states, and it holds neither.
    """
    return tuple(
        sorted(
            {
                rel.parts[0] + ("/" if len(rel.parts) > 1 else "")
                for rel in (p.relative_to(root) for p in tracked)
            }
        )
    )


@dataclass(frozen=True)
class Shapes:
    """A tracked file's name as prose writes it, for the extensions the tree carries.

    `citation` reads `name.ext:12` and `name.ext:12-30`. `filename` reads
    `name.ext` alone: the file a later `(:41)` continues, and the shape a quoted
    citation's path must have.
    """

    citation: re.Pattern[str]
    filename: re.Pattern[str]


def shapes(extensions: Iterable[str]) -> Shapes:
    """A file's name and a citation of one of its lines, for each extension given.

    The caller passes the extensions the tree's tracked files carry. A fixed list
    left `.tpl` out, so `_helpers.tpl:481-492` read as prose and a Helm template
    could be cited by a line number nothing ever looked at. A host and port such
    as `example.com:443` stays out because no tracked file ends in `.com`.

    Matched on the raw line rather than in backticks alone, because this repo
    wrote them as bare prose: "wired as the CI fork-safety job (ci.yml:122-130)".
    """
    alternatives = "|".join(sorted(map(re.escape, extensions), key=len, reverse=True))
    name = rf"[A-Za-z0-9._/-]+\.(?:{alternatives})"
    return Shapes(re.compile(rf"({name}):(\d+)(?:-(\d+))?\b"), re.compile(rf"{name}\b"))


# A line number written without its file, continuing the citation before it:
# "(:41)", "(:108,165)", "an env var, :86-111)". It names a line of whichever
# file the paragraph named last, so it drifts exactly as `path:line` does. A
# colon-number glued to a word, a dot, a slash or a bracket is a host's port or
# an address, not this; it is read outside code spans, where `:8765` is a port
# written as code; and check_doc reads it only after a file is named.
BARE_LINE = re.compile(r"(?<![\w.:/\]\)>-])(:\d+(?:\s*[-,]\s*\d+)*)(?![\w.:/])")

# A quoted citation: a backticked span naming a file and, in double quotes,
# text that file holds. The quote runs to the span's last double quote, so it
# may itself contain one: `catalog/druid/values.yaml:"a="b""` quotes `a="b"`.
QUOTE_CITATION = re.compile(r'^(?P<path>[A-Za-z0-9._/-]+):"(?P<quote>.+)"$')

# GitHub's anchor for a line or a range of them: `#L41`, `#L41-L50`, and with
# columns, `#L41C3-L50C7`. On a path into this tree it is a citation by line
# number, written as a link.
LINE_ANCHOR = re.compile(r"#L\d+(?:C\d+)?(?:-L\d+(?:C\d+)?)?$")

# A heading ends the paragraph before it, as a blank line does.
HEADING = re.compile(r"^\s{0,3}#{1,6}(?:\s|$)")

BY_LINE = (
    "cites by line number, which goes on naming that line whatever the file holds "
    'there — quote the text: `path:"text"`'
)

# Inline link. The target stops at whitespace so a titled link — [x](path "T") —
# yields the path rather than `path "T"`, which resolved to nothing and so was
# skipped as a non-path rather than reported as a broken one.
LINK = re.compile(r"\[[^\]]*\]\(\s*<?([^)\s>]+)>?(?:\s+[\"'(][^)]*)?\)")

# Reference-style link definition: `[label]: target`. A different syntax for the
# same claim, and invisible to the inline pattern.
LINK_DEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?([^\s>]+)>?")
CODE_SPAN = re.compile(r"`([^`\n]+)`")
FENCE = re.compile(r"^\s*```", re.M)
# `task` is also an ordinary English noun, and a Druid one — "task pods", "the
# task template", "the k8s task runner". A reference is a claim about the CLI
# only when it is formatted as a command: inside backticks, or at the start of a
# line in a fenced block. Matching the bare word instead reports on a population
# the Taskfile was never part of.
# The first segment allows hyphens too. Without them the pattern truncated at
# the first `-`, so `task validate-nonexistent` matched `validate`, a real
# target, and the fabricated name passed while being COUNTED as checked — the
# most natural way to write a wrong target was the one shape invisible to the
# gate. Anchored at both ends so a partial match cannot stand in for the whole.
# The first segment allows hyphens. Without them the pattern truncated at the
# first `-`, so `task validate-nonexistent` matched `validate`, a real target,
# and the fabricated name passed while being COUNTED as checked — the most
# natural way to write a wrong target was the one shape invisible to the gate.
#
# The target is bounded by whitespace or end-of-string rather than by `$` alone,
# because this repo documents `task render ENVIRONMENT=staging` and anchoring
# hard at the line end silently dropped every invocation carrying an argument:
# 34 of 181 references, a fifth of the corpus, stopping being checked to fix a
# false negative in the other direction.
TASK_REF = re.compile(r"^task\s+([a-z][a-z0-9-]*(?::[a-z0-9-]+)*)(?:\s|$)")


def strip_fences(text: str) -> str:
    """Blank fenced code blocks, preserving line count.

    Blanked rather than removed so a reported line number still resolves in the
    file the reader opens.
    """
    out, inside = [], False
    for line in text.splitlines(keepends=True):
        if FENCE.match(line):
            inside = not inside
            out.append("\n")
            continue
        out.append("\n" if inside else line)
    return "".join(out)


def task_targets(root: pathlib.Path) -> set[str]:
    """Target names the Taskfile of the tree UNDER TEST defines."""
    text = (root / "Taskfile.yaml").read_text()
    return set(re.findall(r"^  ([a-z][a-z0-9]*(?::[a-z0-9-]+)*):$", text, re.M))


def candidates(text: str):
    """(line, reference, came-from-a-link) for each claim outside fenced code."""
    body = strip_fences(text)
    for lineno, line in enumerate(body.splitlines(), 1):
        for m in LINK.finditer(line):
            yield lineno, m.group(1), True
        link_def = LINK_DEF.match(line)
        if link_def:
            yield lineno, link_def.group(1), True
        for m in CODE_SPAN.finditer(line):
            yield lineno, m.group(1), False


def command_spans(text: str):
    """(line, command) for every span written as a shell command.

    Two spellings count: a backticked span, and a line inside a fenced block.
    Both are the author saying "this is a command", which is what makes the
    target a claim rather than a word.
    """
    inside = False
    for lineno, line in enumerate(text.splitlines(), 1):
        if FENCE.match(line):
            inside = not inside
            continue
        if inside:
            yield lineno, line.strip().lstrip("$ ").strip()
            continue
        for m in CODE_SPAN.finditer(line):
            yield lineno, m.group(1).strip().lstrip("$ ").strip()


def cites_a_file(path: str, rooted: tuple[str, ...], shape: Shapes) -> bool:
    """Whether a quoted citation's path has the shape of a file in this tree.

    It starts at a top-level entry, or ends in an extension a tracked file
    carries. Short of that, `json:"name"` and `name:"foo"` are code, not
    citations, and were reported as quoting files that do not exist.
    """
    return path.startswith(rooted) or shape.filename.fullmatch(path) is not None


def is_repo_path(ref: str, from_link: bool, rooted: tuple[str, ...]) -> bool:
    if ref.startswith(("http://", "https://", "mailto:", "#", "oci://", "git@")):
        return False
    if PLACEHOLDER.search(ref):
        return False
    ref = ref.split("#", 1)[0].strip()
    if not ref or ref.startswith("/") or " " in ref:
        return False
    if from_link:
        return True
    return ref.startswith(rooted)


def tracked_files(root: pathlib.Path) -> list[pathlib.Path]:
    """The files this repository OWNS, or exit 2 — never a filesystem walk.

    CI checks sibling repositories and downloaded tools into the same directory
    tree. A gate that walks the filesystem grades those too — and a finding in a
    neighbour is correct and useless, because the seat it stops is not the seat
    that can fix it.

    `git ls-files` is the boundary, and it is the ONLY boundary. A walk kept as
    a fallback for the non-repository case is that same defect behind a door
    that opens on exactly the trees where nothing else establishes the boundary,
    so it cannot be the safe branch — it is the unsafe one, taken unattended.

    git therefore determines WHICH FILES this gate examines, which makes it an
    authority over the population and not a tool the gate merely runs. Absent or
    answering for a non-repository, the population is unknown; an unknown
    population is not an empty one, and this exits 2 rather than reporting a
    tree it could not enumerate.
    """
    if shutil.which("git") is None:
        print(
            "Cannot run: git is not on PATH. This gate examines the tracked set, "
            "so without git the population is unknown — which is not the same as "
            "empty, and not something to substitute a filesystem walk for."
        )
        sys.exit(CANNOT_RUN)
    out = gatelib.run(["git", "ls-files", "-z"], cwd=root, timeout=120, what="git ls-files")
    if out.returncode != 0:
        err = (out.stderr or "").strip().splitlines()
        print(
            f"Cannot run: `git ls-files` failed in {root} — "
            f"{err[0] if err else f'exit {out.returncode}'}"
        )
        print(
            "This gate examines the tracked set and could not determine it, so it "
            "has checked nothing."
        )
        sys.exit(CANNOT_RUN)
    files = [root / rel for rel in out.stdout.split("\0") if rel and (root / rel).is_file()]
    if not files:
        print(
            f"Cannot run: `git ls-files` reports no tracked files in {root}. A gate "
            f"over an empty population passes for the same reason a clean tree does."
        )
        sys.exit(CANNOT_RUN)
    return files


@dataclass
class Tree:
    """What the README's drawing claims about the tree."""

    dirs: set[str]
    files: set[str]
    globs: set[str]
    # The directories whose contents the drawing lists, each with the
    # subdirectories it names there.
    listed: dict[str, set[str]]
    unread: list[str]

    def paths(self) -> int:
        return len(self.dirs) + len(self.files) + len(self.globs)


def tree_block(text: str) -> list[str] | None:
    """The lines of the first fenced block under TREE_HEADING, or None."""
    in_section = in_fence = False
    block: list[str] = []
    for line in text.splitlines():
        if FENCE.match(line):
            if in_fence and in_section:
                return block
            in_fence = not in_fence
            continue
        if in_fence:
            if in_section:
                block.append(line)
        elif HEADING.match(line):
            in_section = line.strip() == TREE_HEADING
    return None


def read_tree(block: list[str]) -> Tree:
    """The paths the drawing names, with its root on the first line and each
    entry joined to the directory above it."""
    tree = Tree(set(), set(), set(), {}, [])
    if not block or not re.fullmatch(r"[\w.-]+/", block[0].strip()):
        tree.unread.append(block[0] if block else "(an empty drawing)")
        return tree
    entries: list[tuple[int, str]] = []
    open_entry: tuple[int, str] | None = None
    for line in block[1:]:
        if open_entry is not None:
            # A brace list wrapped onto this line; the drawing's own characters
            # and the alignment come first.
            depth, text = open_entry
            text += line.lstrip("│ ").split("#", 1)[0].strip()
            open_entry = None if "}" in text else (depth, text)
            if open_entry is None:
                entries.append((depth, text))
            continue
        entry = TREE_ENTRY.fullmatch(line)
        if entry is None:
            rest = line.strip("│ ")
            if rest and not rest.startswith("#"):
                tree.unread.append(line)
            continue
        depth, text = len(entry.group("indent")) // 4, entry.group("entry")
        if "{" in text and "}" not in text:
            open_entry = (depth, text)
        else:
            entries.append((depth, text))
    if open_entry is not None:
        tree.unread.append(open_entry[1])
    above: list[str] = []
    for depth, text in entries:
        if depth > len(above):
            tree.unread.append(text)
            continue
        del above[depth:]
        parent = above[-1] if above else ""
        here = tree.listed.setdefault(parent, set())
        braces = TREE_BRACES.fullmatch(text)
        if braces:
            path = f"{parent}{braces.group('dir')}/"
            here.add(braces.group("dir"))
            children = {c.strip() for c in braces.group("children").split(",")}
            tree.listed[path] = children
            tree.dirs |= {path} | {f"{path}{child}/" for child in children}
            above.append(path)
        elif "{" in text or "}" in text:
            tree.unread.append(text)
        elif text.endswith("/"):
            here.add(text[:-1])
            tree.dirs.add(f"{parent}{text}")
            above.append(f"{parent}{text}")
        elif "*" in text:
            tree.globs.add(f"{parent}{text}")
        else:
            tree.files.add(f"{parent}{text}")
    return tree


def tree_failures(tree: Tree, relative: Iterable[str]) -> list[str]:
    """Where the drawing differs from the tracked files, given relative to the
    root."""
    files = set(relative)
    dirs: set[str] = set()
    subdirs: dict[str, set[str]] = {}
    for rel in files:
        parts = rel.split("/")
        for depth in range(len(parts) - 1):
            parent = "".join(f"{part}/" for part in parts[:depth])
            dirs.add(f"{parent}{parts[depth]}/")
            subdirs.setdefault(parent, set()).add(parts[depth])
    failures = [
        f"{TREE_DOC}: its directory tree has a line it cannot read: {line!r}"
        for line in tree.unread
    ]
    for path in sorted(tree.dirs - dirs):
        failures.append(
            f"{TREE_DOC}: its directory tree names `{path}`, which git tracks nothing under"
        )
    for path in sorted(tree.files - files):
        failures.append(f"{TREE_DOC}: its directory tree names `{path}`, which git does not track")
    for glob in sorted(tree.globs):
        parent, _, name = glob.rpartition("/")
        if not any(
            rel.rpartition("/")[0] == parent and fnmatch.fnmatchcase(rel.rpartition("/")[2], name)
            for rel in files
        ):
            failures.append(
                f"{TREE_DOC}: its directory tree names `{glob}`, which matches no tracked file"
            )
    for parent, named in sorted(tree.listed.items()):
        for child in sorted(subdirs.get(parent, set()) - named):
            if not child.startswith("."):
                failures.append(
                    f"{TREE_DOC}: its directory tree lists what `{parent or './'}` holds but "
                    f"leaves out `{parent}{child}/`"
                )
    return failures


class AddonLine(NamedTuple):
    """A category's line: the addons it names, or, where it is in a shape
    ADDON_LINE does not read, none and the line as written."""

    category: str
    addons: tuple[str, ...]
    unread: str | None = None


def addon_list(text: str) -> list[AddonLine] | None:
    """Each category line under ADDON_LIST_HEADING, outside fenced blocks, or
    None when the section holds none."""
    listed: list[AddonLine] = []
    in_section = in_fence = False
    for line in text.splitlines():
        if FENCE.match(line):
            in_fence = not in_fence
        elif in_fence:
            continue
        elif HEADING.match(line):
            if listed:
                break
            in_section = line.strip() == ADDON_LIST_HEADING
        elif not in_section:
            continue
        elif entry := ADDON_LINE.fullmatch(line.strip()):
            addons = tuple(name.strip() for name in entry["addons"].split(","))
            listed.append(AddonLine(entry["category"], addons))
        elif item := ADDON_ITEM.match(line.strip()):
            listed.append(AddonLine(item["category"], (), line.strip()))
    return listed or None


def addon_list_failures(listed: list[AddonLine], relative: Iterable[str]) -> list[str]:
    """Where the list differs from the addon directories git tracks a file under,
    given the tracked files relative to the root."""
    tracked: dict[str, set[str]] = {}
    for rel in relative:
        parts = rel.split("/")
        if len(parts) > 3 and parts[0] == "addons":
            tracked.setdefault(parts[1], set()).add(parts[2])
    failures: list[str] = []
    seen: set[str] = set()
    for category, addons, unread in listed:
        where = f"`addons/{category}/`"
        if unread is not None:
            failures.append(
                f"{ADDON_LIST_DOC}: its addon list has a line this check cannot read: "
                f"{unread!r}. Write it on one line, as - **{where}** — one-addon, "
                f"another-addon (a note)"
            )
            seen.add(category)
            continue
        if category in seen:
            failures.append(f"{ADDON_LIST_DOC}: its addon list names {where} twice")
            continue
        seen.add(category)
        if category not in tracked:
            failures.append(
                f"{ADDON_LIST_DOC}: its addon list names {where}, which git tracks no addon under"
            )
            continue
        named: set[str] = set()
        for addon in addons:
            if addon in named:
                failures.append(
                    f"{ADDON_LIST_DOC}: its addon list names `{addon}` twice under {where}"
                )
            elif addon not in tracked[category]:
                failures.append(
                    f"{ADDON_LIST_DOC}: its addon list names `{addon}` under {where}, "
                    f"which git tracks nothing under"
                )
            named.add(addon)
        for addon in sorted(tracked[category] - named):
            failures.append(
                f"{ADDON_LIST_DOC}: its addon list leaves out `addons/{category}/{addon}/`"
            )
    for category in sorted(tracked.keys() - seen):
        failures.append(f"{ADDON_LIST_DOC}: its addon list leaves out `addons/{category}/`")
    return failures


def normalize(text: str) -> str:
    """Every run of whitespace as one space: a quote may wrap where the file does not."""
    return " ".join(text.split())


def quote_failure(root: pathlib.Path, doc: pathlib.Path, path: str, quote: str) -> str | None:
    """Why a quoted citation does not hold, or None when it does.

    The path resolves against the document's directory and then the repo root,
    as a path reference does. A bare filename resolves only where one of those
    holds it, so `ci.yml:"..."` names nothing: the citation must say which file.
    """
    target = next((base / path for base in (doc.parent, root) if (base / path).is_file()), None)
    if target is None:
        return f"`{path}` in a quoted citation names no file"
    found = normalize(target.read_text(errors="replace")).count(normalize(quote))
    if found == 1:
        return None
    if found == 0:
        return f'{path} does not hold "{quote}" — the citation outlived the text it quoted'
    return f'{path} holds "{quote}" {found} times — quote enough of it to name one place'


def _blank(m: re.Match[str]) -> str:
    return " " * len(m.group(0))


def check_doc(
    root: pathlib.Path,
    doc: pathlib.Path,
    rooted: tuple[str, ...],
    targets: set[str],
    shape: Shapes,
) -> tuple[int, int, list[str]]:
    """(references examined, quoted citations among them, failures) for one document.

    `shape` is `shapes()` over the tree's tracked extensions.
    """
    rel_doc = doc.relative_to(root)
    text = doc.read_text()
    failures: list[str] = []
    checked = quotes = 0

    for lineno, ref, from_link in candidates(text):
        # A quoted citation is a span with a path in it, and the quote below
        # checks it. Read as a path, `scripts/x.py:"BANDS"` names no file.
        if not from_link and QUOTE_CITATION.match(ref.strip()):
            continue
        if not is_repo_path(ref, from_link, rooted):
            continue
        checked += 1
        bare = ref.split("#", 1)[0].strip().rstrip("/")
        # Relative to the document, then to the repo root: both spellings
        # appear in this tree and both are legitimate.
        if not ((doc.parent / bare).exists() or (root / bare).exists()):
            failures.append(f"{rel_doc}:{lineno}: `{ref}` names no file or directory")
        elif LINE_ANCHOR.search(ref):
            failures.append(f"{rel_doc}:{lineno}: `{ref}` {BY_LINE}")

    for lineno, cmd in command_spans(text):
        m = TASK_REF.match(cmd)
        if not m:
            continue
        name = m.group(1)
        checked += 1
        if name not in targets:
            failures.append(
                f"{rel_doc}:{lineno}: `task {name}` names no target the Taskfile defines"
            )

    named: str | None = None  # the file this paragraph named last
    for lineno, line in enumerate(strip_fences(text).splitlines(), 1):
        if not line.strip() or HEADING.match(line):
            named = None
        prose = line
        files: list[tuple[int, str]] = []  # (where its name ends, the file)
        for span in CODE_SPAN.finditer(line):
            q = QUOTE_CITATION.match(span.group(1).strip())
            if q is None or not cites_a_file(q.group("path"), rooted, shape):
                continue
            checked += 1
            quotes += 1
            failure = quote_failure(root, doc, q.group("path"), q.group("quote"))
            if failure:
                failures.append(f"{rel_doc}:{lineno}: {failure}")
            files.append((span.end(), q.group("path")))
            # Blanked, so `values.yaml:12` inside quoted text is read as part of
            # the quote rather than as this document citing a line.
            prose = prose.replace(span.group(0), _blank(span), 1)
        for m in shape.citation.finditer(prose):
            checked += 1
            failures.append(f"{rel_doc}:{lineno}: `{m.group(0)}` {BY_LINE}")
        files = sorted(files + [(m.end(), m.group(0)) for m in shape.filename.finditer(prose)])
        for m in BARE_LINE.finditer(CODE_SPAN.sub(_blank, prose)):
            before = [name for end, name in files if end <= m.start()]
            cited = before[-1] if before else named
            if cited is None:
                continue
            checked += 1
            failures.append(
                f"{rel_doc}:{lineno}: `{m.group(1)}` reads as a line of {cited}, named before "
                f'it — quote the text instead: `path:"text"`, or write a port as code'
            )
        if files:
            named = files[-1][1]
    return checked, quotes, failures


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--root", default=str(ROOT), help="tree to check (default: the repo)")
    args = ap.parse_args(argv)
    root = pathlib.Path(args.root).resolve()

    tracked = tracked_files(root)
    docs = sorted(p for p in tracked if p.suffix == ".md")
    if len(docs) < MIN_DOCS:
        print(
            f"FAIL  found {len(docs)} markdown file(s), fewer than the {MIN_DOCS} this "
            f"repo carries — the glob no longer matches the tree, so a pass here "
            f"would prove nothing."
        )
        return 2

    targets = task_targets(root)
    if not targets:
        print(
            "FAIL  read no task targets out of Taskfile.yaml — the parser and the "
            "Taskfile disagree, so every `task ...` reference would pass unchecked."
        )
        return 2

    rooted = rooted_prefixes(root, tracked)
    shape = shapes({p.suffix[1:] for p in tracked if p.suffix})
    failures: list[str] = []
    checked = quotes = 0
    for doc in docs:
        n, q, found = check_doc(root, doc, rooted, targets, shape)
        checked += n
        quotes += q
        failures += found

    if checked < MIN_REFS:
        print(
            f"FAIL  extracted only {checked} reference(s) from {len(docs)} document(s), "
            f"fewer than the {MIN_REFS} this repo's prose carries — the extractor is "
            f"matching almost nothing."
        )
        return 2

    if quotes < MIN_QUOTES:
        print(
            f"FAIL  read only {quotes} quoted citation(s), fewer than the {MIN_QUOTES} "
            f"docs/threat-model.md alone carries — the quote extractor is matching "
            f"almost nothing, so a citation that outlived its text would pass."
        )
        return 2

    readme = root / TREE_DOC
    block = tree_block(readme.read_text(encoding="utf-8")) if readme.is_file() else None
    if block is None:
        print(
            f"FAIL  {TREE_DOC} has no fenced block under '{TREE_HEADING}', so its "
            f"directory tree, the one drawing of this tree a reader is given, would "
            f"go unchecked."
        )
        return 2
    tree = read_tree(block)
    if tree.paths() < MIN_TREE_PATHS:
        print(
            f"FAIL  read only {tree.paths()} path(s) out of {TREE_DOC}'s directory "
            f"tree, fewer than the {MIN_TREE_PATHS} it names — the drawing and the "
            f"parser disagree, so an entry that went stale would pass."
        )
        return 2
    relative = [p.relative_to(root).as_posix() for p in tracked]
    drift = tree_failures(tree, relative)

    agents = root / ADDON_LIST_DOC
    listed = addon_list(agents.read_text(encoding="utf-8")) if agents.is_file() else None
    if listed is None:
        print(
            f"FAIL  {ADDON_LIST_DOC} has no addon list under '{ADDON_LIST_HEADING}', so "
            f"the list of what each category holds would go unchecked."
        )
        return 2
    addon_drift = addon_list_failures(listed, relative)
    addons = sum(len(line.addons) for line in listed)

    if failures:
        print(f"Prose names {len(failures)} thing(s) that do not resolve:\n")
        for f in failures:
            print(f"  {f}")
        print("\n  Prose that names a path, a target or a script is a claim about the")
        print("  world. State the requirement, or give the command that answers it,")
        print("  or fix the reference.")
    if drift:
        print(
            f"{TREE_DOC}'s directory tree differs from the tracked tree in {len(drift)} place(s):\n"
        )
        for f in drift:
            print(f"  {f}")
    if addon_drift:
        print(
            f"{ADDON_LIST_DOC}'s addon list differs from the tracked tree in "
            f"{len(addon_drift)} place(s):\n"
        )
        for f in addon_drift:
            print(f"  {f}")
    if failures or drift or addon_drift:
        return 1

    print(
        f"✓ all {checked} reference(s) across {len(docs)} document(s) resolve, "
        f"{quotes} of them quoted citations, and {TREE_DOC}'s directory tree names "
        f"{tree.paths()} tracked path(s), with every subdirectory wherever it lists a "
        f"directory's contents, and {ADDON_LIST_DOC}'s addon list names all {addons} "
        f"addon(s) in its {len(listed)} categories"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
