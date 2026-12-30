"""Unit tests for the prose gate's extractors.

The positive control proves the gate rejects a bad reference on the real tree.
It cannot prove the gate draws the right boundary around what counts as a
reference, because the real tree contains no colliding pair — and that boundary
is where this gate is most likely to be wrong in a way nothing surfaces. A
population too wide buries a real finding in noise until readers stop looking;
too narrow and the gate passes over the claims it exists to check.

So these exercise the classification directly, with the shapes this repo's prose
actually contains.
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

from gateloader import load

gate = load("check-named-things")

# The prefixes are derived from the tree under test, not from module state, so
# a caller must supply them. Pinning the real repo's here keeps these unit
# tests asserting the classification rule rather than the tree's shape.
REPO = pathlib.Path(__file__).resolve().parent.parent.parent
ROOTED = gate.rooted_prefixes(REPO, gate.tracked_files(REPO))


class ClassifyReference(unittest.TestCase):
    def test_rooted_backtick_is_a_claim(self):
        self.assertTrue(gate.is_repo_path("scripts/check-sync-waves.py", False, ROOTED))
        self.assertTrue(gate.is_repo_path("docs/runbooks/rollback.md", False, ROOTED))
        # A prefix rule that left `.git` out took `.github/` with it.
        self.assertTrue(gate.is_repo_path(".github/workflows/ci.yml", False, ROOTED))

    def test_bare_convention_name_is_not_a_claim(self):
        # `values.yaml` in this repo's prose means "the addon's values.yaml": a
        # convention true of forty-odd directories and of no repo-root path.
        for ref in ("values.yaml", "values-development.yaml", "kustomization.yaml"):
            with self.subTest(ref=ref):
                self.assertFalse(gate.is_repo_path(ref, False, ROOTED))

    def test_link_target_is_always_a_claim(self):
        # A link is a promise that following it arrives somewhere, whatever the
        # target looks like.
        self.assertTrue(gate.is_repo_path("README.md", True, ROOTED))
        self.assertTrue(gate.is_repo_path("../architecture/overview.md", True, ROOTED))

    def test_external_and_placeholder_references_are_skipped(self):
        for ref in (
            "https://taskfile.dev/",
            "mailto:x@example.com",
            "#anchor",
            "oci://docker.io/envoyproxy/ai-gateway-helm",
            "git@github.com:nanohype/clusters.git",
            "addons/<category>/<name>/",
            "{{ .path }}",
            "a b c",
        ):
            with self.subTest(ref=ref):
                self.assertFalse(gate.is_repo_path(ref, False, ROOTED))
                if ref.startswith(("http", "mailto", "#", "oci", "git@")) or "<" in ref:
                    self.assertFalse(gate.is_repo_path(ref, True, ROOTED))


class TaskReferences(unittest.TestCase):
    def test_task_as_a_noun_is_not_a_command(self):
        # Druid calls its unit of work a task. "the overlord launches task pods"
        # is prose, and reading it as a CLI invocation reports on a population
        # the Taskfile was never part of.
        prose = "the overlord launches task pods as Jobs from the task template\n"
        self.assertEqual(list(gate.command_spans(prose)), [])

    def test_backticked_command_is_a_claim(self):
        spans = dict(gate.command_spans("Run `task validate` before opening a PR.\n"))
        self.assertIn("task validate", spans.values())

    def test_fenced_command_is_a_claim(self):
        doc = "```bash\ntask render\n```\n"
        self.assertIn("task render", dict(gate.command_spans(doc)).values())

    def test_shell_prompt_is_stripped(self):
        doc = "```bash\n$ task scan\n```\n"
        self.assertIn("task scan", dict(gate.command_spans(doc)).values())


class FenceHandling(unittest.TestCase):
    def test_line_count_survives_blanking(self):
        # Line numbers in a finding must resolve in the file the reader opens.
        doc = "a\n```\nb\nc\n```\nd\n"
        self.assertEqual(len(gate.strip_fences(doc).splitlines()), len(doc.splitlines()))

    def test_fenced_content_is_removed_from_the_path_view(self):
        doc = "```\n`addons/nope/missing.yaml`\n```\n"
        self.assertEqual(list(gate.candidates(doc)), [])

    def test_unfenced_content_survives(self):
        doc = "see `scripts/check-sync-waves.py` for the table\n"
        refs = [r for _, r, _ in gate.candidates(doc)]
        self.assertIn("scripts/check-sync-waves.py", refs)

    def test_both_link_syntaxes_are_claims_on_their_own_line(self):
        doc = (
            "intro\n"
            'see [the runbook](docs/runbooks/rollback.md "title")\n'
            "[waves]: <scripts/check-sync-waves.py>\n"
        )
        self.assertEqual(
            list(gate.candidates(doc)),
            [(2, "docs/runbooks/rollback.md", True), (3, "scripts/check-sync-waves.py", True)],
        )


class TaskfileTargets(unittest.TestCase):
    """The targets a `task` command may name are the Taskfile's own, read from the
    tree under test."""

    def test_top_level_and_namespaced_targets_are_read(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "Taskfile.yaml").write_text(
                "version: '3'\n"
                "tasks:\n"
                "  lint:\n"
                "    cmds: [ruff check .]\n"
                "  validate:helm-render:\n"
                "    desc: render every addon\n"
                "  reverify:gates:\n"
                "    cmds:\n"
                "      - task: validate\n"
            )
            self.assertEqual(
                gate.task_targets(root), {"lint", "validate:helm-render", "reverify:gates"}
            )


# What main() derives from a tree's tracked files; the unit tests pin a set.
SHAPE = gate.shapes(("yaml", "yml", "py", "sh", "md", "tpl"))
CITATION = SHAPE.citation


class LineNumberShapes(unittest.TestCase):
    """What reads as a citation by line number, and what does not."""

    def test_citation_shape_is_recognised(self):
        m = CITATION.search("wired as the fork-safety job (ci.yml:122-130).")
        self.assertIsNotNone(m)
        assert m is not None
        self.assertEqual(m.group(1), "ci.yml")
        self.assertEqual((m.group(2), m.group(3)), ("122", "130"))

    def test_single_line_citation(self):
        m = CITATION.search("the base keeps it at verify-images.yaml:21")
        self.assertIsNotNone(m)
        assert m is not None
        self.assertEqual((m.group(1), m.group(2), m.group(3)), ("verify-images.yaml", "21", None))

    def test_a_version_is_not_a_citation(self):
        # `chart 1.4.2` and `KSV-0012` must not read as file:line.
        self.assertIsNone(CITATION.search("cert-manager v1.21.1"))
        self.assertIsNone(CITATION.search("KSV-0012/0023"))

    def test_a_template_is_cited_like_any_tracked_file(self):
        # A fixed extension list left .tpl out, and a Helm template's lines were
        # cited for months with nothing reading the citation.
        m = CITATION.search("soft topology spread (_helpers.tpl:481-492)")
        self.assertIsNotNone(m)
        assert m is not None
        self.assertEqual(m.group(1), "_helpers.tpl")

    def test_a_host_and_port_is_not_a_citation(self):
        # No tracked file ends in .com, so the derived pattern cannot read one.
        self.assertIsNone(CITATION.search("the API answers at api.example.com:443"))

    def test_a_file_named_alone_is_read(self):
        # The file a later `(:41)` continues, written with no line of its own.
        m = SHAPE.filename.search("sessions cap at 1h in platform.yaml (:41)")
        self.assertIsNotNone(m)
        assert m is not None
        self.assertEqual(m.group(0), "platform.yaml")
        self.assertIsNone(SHAPE.filename.search("the API answers at api.example.com"))

    def test_a_line_number_continuing_a_citation_is_read(self):
        for text in ("(:167)", "sessions cap at 1h (:41).", "(:108,165)", "an env var, :86-111)."):
            with self.subTest(text=text):
                self.assertIsNotNone(gate.BARE_LINE.search(text))

    def test_a_port_or_an_address_is_not_a_continuation(self):
        for text in (
            "https://grafana.example.com:3000/d/x",
            "localhost:8080",
            "[::1]:9090",
            "v1.2:3",
            "ratio 2:1",
        ):
            with self.subTest(text=text):
                self.assertIsNone(gate.BARE_LINE.search(text))


class CheckDoc(unittest.TestCase):
    """The verdict check_doc gives each citation shape, over a small tree."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        (self.root / "docs").mkdir()
        (self.root / "scripts").mkdir()
        (self.root / "scripts" / "gate.py").write_text(
            "BANDS = {\n    'bootstrap': (0, 2),\n}\n# twice: x\n# twice: x\n"
        )

    def tearDown(self):
        self._tmp.cleanup()

    def verdict(self, text: str, untracked: str = "") -> tuple[int, int, list[str]]:
        """check_doc over a document holding `text`, every file but `untracked/` tracked."""
        doc = self.root / "docs" / "model.md"
        doc.write_text(text + "\n")
        tracked = [
            f
            for f in self.root.rglob("*")
            if f.is_file() and not (untracked and f.relative_to(self.root).parts[0] == untracked)
        ]
        rooted = gate.rooted_prefixes(self.root, tracked)
        return gate.check_doc(self.root, doc, rooted, {"docs"}, SHAPE)

    def test_a_quote_the_file_holds_once_resolves(self):
        checked, quotes, failures = self.verdict('the bands (`scripts/gate.py:"BANDS = {"`)')
        self.assertEqual((checked, quotes, failures), (1, 1, []))

    def test_a_quote_that_wraps_where_the_file_does_not_resolves(self):
        # The file breaks the line after the brace and indents the next; the
        # quote runs on. Whitespace is a layout choice, not content.
        _, _, failures = self.verdict("""`scripts/gate.py:"BANDS = { 'bootstrap': (0, 2),"`""")
        self.assertEqual(failures, [])

    def test_a_quote_the_file_no_longer_holds_fails(self):
        _, _, failures = self.verdict('`scripts/gate.py:"BANDS = ["`')
        self.assertEqual(len(failures), 1)
        self.assertIn('scripts/gate.py does not hold "BANDS = ["', failures[0])

    def test_a_quote_the_file_holds_twice_fails(self):
        _, _, failures = self.verdict('`scripts/gate.py:"# twice: x"`')
        self.assertEqual(len(failures), 1)
        self.assertIn("2 times", failures[0])

    def test_a_quote_naming_no_file_fails(self):
        _, _, failures = self.verdict('`scripts/gone.py:"BANDS = {"`')
        self.assertEqual(
            failures, ["docs/model.md:1: `scripts/gone.py` in a quoted citation names no file"]
        )

    def test_a_bare_filename_names_no_file(self):
        # gate.py is under scripts/. A citation has to say which file it means.
        _, _, failures = self.verdict('`gate.py:"BANDS = {"`')
        self.assertIn("`gate.py` in a quoted citation names no file", failures[0])

    def test_a_quote_resolves_against_the_document_directory_too(self):
        (self.root / "docs" / "notes.md").write_text("alpha beta\n")
        _, quotes, failures = self.verdict('`notes.md:"alpha beta"`')
        self.assertEqual((quotes, failures), (1, []))

    def test_a_quote_without_spaces_is_not_also_read_as_a_path(self):
        # As a path, `scripts/gate.py:"BANDS"` names nothing on disk.
        checked, quotes, failures = self.verdict('`scripts/gate.py:"BANDS"`')
        self.assertEqual((checked, quotes, failures), (1, 1, []))

    def test_a_line_number_inside_a_quote_is_part_of_the_quote(self):
        (self.root / "scripts" / "notes.py").write_text("# see values.yaml:12 for the default\n")
        _, quotes, failures = self.verdict('`scripts/notes.py:"see values.yaml:12 for"`')
        self.assertEqual((quotes, failures), (1, []))

    def test_a_line_citation_fails(self):
        _, _, failures = self.verdict("the bands (scripts/gate.py:1)")
        self.assertEqual(len(failures), 1)
        self.assertIn("`scripts/gate.py:1` cites by line number", failures[0])

    def test_a_range_citation_fails(self):
        _, _, failures = self.verdict("the bands (scripts/gate.py:1-3)")
        self.assertEqual(len(failures), 1)
        self.assertIn("`scripts/gate.py:1-3` cites by line number", failures[0])

    def test_a_line_citation_in_backticks_fails(self):
        _, _, failures = self.verdict("the bands (`scripts/gate.py:1`)")
        self.assertTrue(any("cites by line number" in f for f in failures), failures)

    def test_a_line_number_continuing_a_citation_fails(self):
        _, _, failures = self.verdict(
            'the role (`scripts/gate.py:"BANDS = {"`) caps sessions at 1h (:41), budgets (:108,165)'
        )
        self.assertEqual(len(failures), 2)
        self.assertIn("`:41` reads as a line of scripts/gate.py, named before it", failures[0])

    def test_a_line_number_continues_the_last_file_named_before_it(self):
        _, _, failures = self.verdict("`README.md` and then `scripts/gate.py` (:2)")
        self.assertEqual(len(failures), 1)
        self.assertIn("`:2` reads as a line of scripts/gate.py", failures[0])

    def test_a_line_number_continues_a_file_named_on_an_earlier_line(self):
        # A hard-wrapped paragraph: the file on one line, its line on the next.
        _, _, failures = self.verdict(
            "the bands are in platform.yaml, and\nsessions cap at 1h (:41)"
        )
        self.assertEqual(
            failures,
            [
                "docs/model.md:2: `:41` reads as a line of platform.yaml, named before it — "
                'quote the text instead: `path:"text"`, or write a port as code'
            ],
        )

    def test_a_port_with_no_file_named_before_it_is_not_a_line(self):
        checked, quotes, failures = self.verdict("the agent scrapes Falco on :8765 (:9443)")
        self.assertEqual((checked, quotes, failures), (0, 0, []))

    def test_a_blank_line_ends_the_paragraph_that_named_a_file(self):
        _, _, failures = self.verdict("see `scripts/gate.py`\n\nthe agent scrapes Falco (:8765)")
        self.assertEqual(failures, [])

    def test_a_heading_ends_the_paragraph_that_named_a_file(self):
        _, _, failures = self.verdict("see `scripts/gate.py`\n## Ports\nthe agent scrapes (:8765)")
        self.assertEqual(failures, [])

    def test_a_port_written_as_code_is_not_a_continuation(self):
        _, _, failures = self.verdict("see `scripts/gate.py`; the webserver listens on (`:8765`)")
        self.assertEqual(failures, [])

    def test_code_that_is_not_a_path_and_a_quote_is_not_a_quoted_citation(self):
        # A struct tag, a key and its value, a dotted values key: none names a file.
        checked, quotes, failures = self.verdict(
            '`json:"name,omitempty"`, `name:"foo"` and `controller.image:"x"`'
        )
        self.assertEqual((checked, quotes, failures), (0, 0, []))

    def test_a_rooted_path_with_no_extension_is_still_a_quoted_citation(self):
        _, quotes, failures = self.verdict('`scripts/gate:"BANDS = {"`')
        self.assertEqual(quotes, 1)
        self.assertEqual(
            failures, ["docs/model.md:1: `scripts/gate` in a quoted citation names no file"]
        )

    def test_a_line_anchor_on_a_path_into_the_tree_fails(self):
        _, _, failures = self.verdict(
            "[the bands](../scripts/gate.py#L1) and `scripts/gate.py#L1-L3`"
        )
        self.assertEqual(len(failures), 2)
        for failure in failures:
            self.assertIn("cites by line number", failure)

    def test_a_heading_anchor_is_not_a_line(self):
        checked, _, failures = self.verdict("[ports](model.md#l10n-and-ports)")
        self.assertEqual((checked, failures), (1, []))

    def test_a_url_with_a_line_anchor_is_not_read(self):
        checked, _, failures = self.verdict(
            "[x](https://github.com/nanohype/eks-gitops/blob/main/scripts/gate.py#L1)"
        )
        self.assertEqual((checked, failures), (0, []))

    def test_a_workflow_path_is_checked(self):
        (self.root / ".github" / "workflows").mkdir(parents=True)
        (self.root / ".github" / "workflows" / "ci.yml").write_text("on: push\n")
        _, _, failures = self.verdict("`.github/workflows/ci.yml` and `.github/workflows/gone.yml`")
        self.assertEqual(
            failures, ["docs/model.md:1: `.github/workflows/gone.yml` names no file or directory"]
        )

    def test_an_untracked_top_level_directory_is_not_a_root(self):
        # Generated output is on disk on one machine and absent on the next.
        (self.root / "build").mkdir()
        (self.root / "build" / "out.yaml").write_text("x: 1\n")
        checked, _, failures = self.verdict("`build/gone.yaml`", untracked="build")
        self.assertEqual((checked, failures), (0, []))

    def test_a_fenced_citation_is_not_read(self):
        checked, quotes, failures = self.verdict("```\nscripts/gate.py:1 and (:41)\n```")
        self.assertEqual((checked, quotes, failures), (0, 0, []))

    def test_a_path_that_exists_resolves(self):
        checked, quotes, failures = self.verdict("the bands live in `scripts/gate.py`")
        self.assertEqual((checked, quotes, failures), (1, 0, []))

    def test_paths_and_targets_are_still_checked(self):
        _, _, failures = self.verdict("see `scripts/gone.py` and run `task nope`")
        self.assertEqual(
            failures,
            [
                "docs/model.md:1: `scripts/gone.py` names no file or directory",
                "docs/model.md:1: `task nope` names no target the Taskfile defines",
            ],
        )


class ReadmeTree(unittest.TestCase):
    """The README's drawing of the tree, read as the claims it makes."""

    DRAWING = [
        "repo/",
        "├── apps/                   # ApplicationSets",
        "│   ├── addons-*.yaml       # one per group",
        "│   ├── extra.yaml",
        "│   └── opt-in/",
        "│",
        "├── addons/                 # Addon configurations",
        "│   ├── net/{cilium,",
        "│   │        dns}/            # wrapped",
        "│   │                         #   and commented",
        "│   └── sec/{falco}/",
        "└── docs/",
    ]
    TRACKED = [
        "apps/addons-a.yaml",
        "apps/extra.yaml",
        "apps/opt-in/x.yaml",
        "addons/net/cilium/values.yaml",
        "addons/net/dns/values.yaml",
        "addons/sec/falco/values.yaml",
        "docs/a.md",
        "docs/runbooks/b.md",
        ".github/workflows/ci.yml",
        "README.md",
    ]

    def test_every_claim_the_drawing_makes(self):
        tree = gate.read_tree(self.DRAWING)
        self.assertEqual(tree.unread, [])
        self.assertEqual(
            tree.dirs,
            {
                "apps/",
                "apps/opt-in/",
                "addons/",
                "addons/net/",
                "addons/net/cilium/",
                "addons/net/dns/",
                "addons/sec/",
                "addons/sec/falco/",
                "docs/",
            },
        )
        self.assertEqual(tree.files, {"apps/extra.yaml"})
        self.assertEqual(tree.globs, {"apps/addons-*.yaml"})
        self.assertEqual(
            tree.listed,
            {
                "": {"apps", "addons", "docs"},
                "apps/": {"opt-in"},
                "addons/": {"net", "sec"},
                "addons/net/": {"cilium", "dns"},
                "addons/sec/": {"falco"},
            },
        )
        self.assertEqual(tree.paths(), 11)
        self.assertEqual(gate.tree_failures(tree, self.TRACKED), [])

    def test_where_the_drawing_and_the_tree_differ(self):
        tracked = [
            path for path in self.TRACKED if not path.startswith(("apps/extra", "apps/addons-"))
        ]
        tracked += ["addons/net/ntp/values.yaml", "apps/rendertest/a_test.go", "apps/addons.json"]
        tree = gate.read_tree([*self.DRAWING, "└── gone/"])
        self.assertEqual(
            gate.tree_failures(tree, tracked),
            [
                "README.md: its directory tree names `gone/`, which git tracks nothing under",
                "README.md: its directory tree names `apps/extra.yaml`, which git does not track",
                "README.md: its directory tree names `apps/addons-*.yaml`, which matches no "
                "tracked file",
                "README.md: its directory tree lists what `addons/net/` holds but leaves out "
                "`addons/net/ntp/`",
                "README.md: its directory tree lists what `apps/` holds but leaves out "
                "`apps/rendertest/`",
            ],
        )

    def test_a_glob_matches_files_in_its_own_directory(self):
        tree = gate.read_tree(["repo/", "└── apps/", "    └── addons-*.yaml"])
        failures = gate.tree_failures(tree, ["apps/nested/addons-a.yaml", "apps/x/y.yaml"])
        self.assertIn("names `apps/addons-*.yaml`, which matches no tracked file", failures[0])

    def test_lines_the_drawing_cannot_hold(self):
        cases = {
            "an empty drawing": [],
            "a drawing that starts at no root": ["├── apps/"],
            "a stray line": ["repo/", "stray text"],
            "an entry under a file": ["repo/", "├── a.yaml", "│   └── b.yaml"],
            "braces of another shape": ["repo/", "└── apps{a,b}"],
            "a brace list that never closes": ["repo/", "└── apps/{a,", "             b,"],
        }
        for case, block in cases.items():
            with self.subTest(case=case):
                tree = gate.read_tree(block)
                self.assertEqual(len(tree.unread), 1, tree)
                failures = gate.tree_failures(tree, ["apps/a/x"])
                self.assertIn("its directory tree has a line it cannot read", failures[0])

    def test_the_block_under_the_heading(self):
        text = (
            "# Title\n\n```\n## Directory Structure\nnot this\n```\n\n"
            "## Directory Structure\n\nProse.\n\n```\nrepo/\n└── docs/\n```\n\n"
            "## Next\n\n```\nother/\n```\n"
        )
        self.assertEqual(gate.tree_block(text), ["repo/", "└── docs/"])
        self.assertIsNone(gate.tree_block("## Directory Structure\n\nNo drawing.\n"))
        self.assertIsNone(gate.tree_block("## Directory Structure\n\n```\nrepo/\n"))

    def test_the_readme_draws_the_tree_it_ships_in(self):
        block = gate.tree_block((REPO / "README.md").read_text(encoding="utf-8"))
        tree = gate.read_tree(block or [])
        self.assertGreaterEqual(tree.paths(), gate.MIN_TREE_PATHS)
        relative = [p.relative_to(REPO).as_posix() for p in gate.tracked_files(REPO)]
        self.assertEqual(gate.tree_failures(tree, relative), [])


class AgentsAddonList(unittest.TestCase):
    """AGENTS.md's list of what each addon category holds, against the tree."""

    TRACKED = [
        "addons/net/cilium/values.yaml",
        "addons/net/dns/base/kustomization.yaml",
        "addons/sec/falco/values.yaml",
        "addons/README.md",
        "addons/sec/notes.md",
    ]

    def test_the_list_under_its_heading(self):
        text = (
            "# Title\n\n```\n## What this repo gives you\n- **`addons/x/`** — y\n```\n\n"
            "## What this repo gives you\n\nProse.\n\n"
            "- **`addons/net/`** — cilium, dns (the CNI and its DNS)\n"
            "```\n- **`addons/fenced/`** — z\n```\n"
            "- **`apps/`** — not a category\n"
            "- **`addons/sec/`** — falco\n\n## Next\n\n- **`addons/late/`** — w\n"
            "\n## What this repo gives you\n\n- **`addons/again/`** — v\n"
        )
        self.assertEqual(
            gate.addon_list(text),
            [gate.AddonLine("net", ("cilium", "dns")), gate.AddonLine("sec", ("falco",))],
        )
        self.assertIsNone(gate.addon_list("## What this repo gives you\n\nNo list.\n"))
        self.assertIsNone(gate.addon_list("- **`addons/net/`** — cilium\n"))

    def test_a_category_line_in_another_shape_is_reported_as_it_stands(self):
        read = "- **`addons/net/`** — cilium, dns\n- **`addons/sec/`** — falco\n"
        for line in (
            "- **`addons/net/`** – cilium, dns",
            "- **`addons/net/`** — cilium (the CNI), dns",
            "- **`addons/net/`** — cilium, dns (a note",
            "* `addons/net`: cilium, dns",
            "+ addons/net — cilium, dns",
        ):
            with self.subTest(line=line):
                # In place of the line that is read, and beside it.
                for text in (read.replace(read.splitlines()[0], line), f"{read}{line}\n"):
                    listed = gate.addon_list(f"## What this repo gives you\n\n{text}")
                    self.assertEqual(
                        gate.addon_list_failures(listed or [], self.TRACKED),
                        [
                            f"AGENTS.md: its addon list has a line this check cannot read: "
                            f"{line!r}. Write it on one line, as - **`addons/net/`** — "
                            f"one-addon, another-addon (a note)"
                        ],
                    )
        # An item about something else is not a category's line.
        other = "- **`dashboards/`** — the boards `addons/net/` charts\n"
        self.assertEqual(
            gate.addon_list(f"## What this repo gives you\n\n{read}{other}"),
            [gate.AddonLine("net", ("cilium", "dns")), gate.AddonLine("sec", ("falco",))],
        )

    def test_a_list_naming_every_addon_once(self):
        listed = [gate.AddonLine("net", ("dns", "cilium")), gate.AddonLine("sec", ("falco",))]
        self.assertEqual(gate.addon_list_failures(listed, self.TRACKED), [])

    def test_where_the_list_and_the_tree_differ(self):
        listed = [
            gate.AddonLine("net", ("cilium", "cilium", "ntp")),
            gate.AddonLine("gone", ("x",)),
            gate.AddonLine("net", ("dns",)),
        ]
        self.assertEqual(
            gate.addon_list_failures(listed, self.TRACKED),
            [
                "AGENTS.md: its addon list names `cilium` twice under `addons/net/`",
                "AGENTS.md: its addon list names `ntp` under `addons/net/`, which git tracks "
                "nothing under",
                "AGENTS.md: its addon list leaves out `addons/net/dns/`",
                "AGENTS.md: its addon list names `addons/gone/`, which git tracks no addon under",
                "AGENTS.md: its addon list names `addons/net/` twice",
                "AGENTS.md: its addon list leaves out `addons/sec/`",
            ],
        )

    def test_agents_lists_every_addon_it_ships(self):
        listed = gate.addon_list((REPO / "AGENTS.md").read_text(encoding="utf-8"))
        self.assertIsNotNone(listed)
        relative = [p.relative_to(REPO).as_posix() for p in gate.tracked_files(REPO)]
        self.assertEqual(gate.addon_list_failures(listed or [], relative), [])


class Main(unittest.TestCase):
    """main() over a tree git tracks: the floors, and the exit status a run earns."""

    TREE = (
        "\n## Directory Structure\n\n```\nfixture/\n├── addons/\n│   └── net/{dns}/\n"
        "├── scripts/\n│   └── gate.py\n└── Taskfile.yaml\n```\n"
    )
    AGENTS = "# Agents\n\n## What this repo gives you\n\n- **`addons/net/`** — dns\n"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self._tmp.name)
        (self.root / "Taskfile.yaml").write_text(
            "version: '3'\ntasks:\n  docs:\n    cmds: [true]\n"
        )
        (self.root / "scripts").mkdir()
        (self.root / "scripts" / "gate.py").write_text("BANDS = {}\n")
        (self.root / "addons" / "net" / "dns").mkdir(parents=True)
        (self.root / "addons" / "net" / "dns" / "values.yaml").write_text("{}\n")
        (self.root / "AGENTS.md").write_text(self.AGENTS)
        (self.root / "README.md").write_text(
            'Run `task docs`. The bands are `scripts/gate.py:"BANDS = {}"`.\n' + self.TREE
        )
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        self.floors = mock.patch.multiple(
            gate, MIN_DOCS=2, MIN_REFS=3, MIN_QUOTES=1, MIN_TREE_PATHS=6
        )
        self.floors.start()

    def tearDown(self):
        self.floors.stop()
        self._tmp.cleanup()

    def run_gate(self) -> tuple[int, str]:
        subprocess.run(["git", "-C", str(self.root), "add", "-A"], check=True)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = gate.main(["--root", str(self.root)])
        return code, out.getvalue()

    def test_a_clean_tree_passes_and_states_its_counts(self):
        code, out = self.run_gate()
        self.assertEqual(code, 0, out)
        self.assertIn(
            "all 3 reference(s) across 2 document(s) resolve, 1 of them quoted citations, and "
            "README.md's directory tree names 6 tracked path(s), with every subdirectory "
            "wherever it lists a directory's contents, and AGENTS.md's addon list names all 1 "
            "addon(s) in its 1 categories",
            out,
        )

    def test_a_readme_without_its_tree_cannot_be_checked(self):
        (self.root / "README.md").write_text(
            'Run `task docs`. The bands are `scripts/gate.py:"BANDS = {}"`.\n'
        )
        code, out = self.run_gate()
        self.assertEqual(code, 2, out)
        self.assertIn("README.md has no fenced block under '## Directory Structure'", out)

    def test_a_tree_the_parser_stopped_reading_cannot_be_checked(self):
        with mock.patch.object(gate, "MIN_TREE_PATHS", 7):
            code, out = self.run_gate()
        self.assertEqual(code, 2, out)
        self.assertIn("read only 6 path(s) out of README.md's directory tree", out)

    def test_an_agents_file_without_its_list_cannot_be_checked(self):
        (self.root / "AGENTS.md").write_text(
            "# Agents\n\n## What this repo gives you\n\nThe gate is `scripts/gate.py`.\n"
        )
        code, out = self.run_gate()
        self.assertEqual(code, 2, out)
        self.assertIn("AGENTS.md has no addon list under '## What this repo gives you'", out)

    def test_a_list_that_left_an_addon_out_fails_the_run(self):
        (self.root / "addons" / "net" / "ntp").mkdir()
        (self.root / "addons" / "net" / "ntp" / "values.yaml").write_text("{}\n")
        (self.root / "README.md").write_text(
            'Run `task docs`. The bands are `scripts/gate.py:"BANDS = {}"`.\n'
            + self.TREE.replace("net/{dns}/", "net/{dns,ntp}/")
        )
        code, out = self.run_gate()
        self.assertEqual(code, 1, out)
        self.assertIn("AGENTS.md's addon list differs from the tracked tree in 1 place(s)", out)
        self.assertIn("its addon list leaves out `addons/net/ntp/`", out)
        self.assertNotIn("directory tree differs", out)

    def test_a_tree_that_left_a_directory_out_fails_the_run(self):
        (self.root / "docs").mkdir()
        (self.root / "docs" / "x.md").write_text("Nothing.\n")
        code, out = self.run_gate()
        self.assertEqual(code, 1, out)
        self.assertIn("README.md's directory tree differs from the tracked tree in 1 place(s)", out)
        self.assertIn("lists what `./` holds but leaves out `docs/`", out)
        self.assertNotIn("Prose names", out)

    def test_a_stale_citation_fails_the_run(self):
        (self.root / "scripts" / "gate.py").write_text("BANDS = {'x': (0, 1)}\n")
        code, out = self.run_gate()
        self.assertEqual(code, 1, out)
        self.assertIn('scripts/gate.py does not hold "BANDS = {}"', out)
        self.assertNotIn("directory tree differs", out)

    def test_a_line_citation_fails_the_run(self):
        (self.root / "README.md").write_text(
            'Run `task docs`. The bands are `scripts/gate.py:"BANDS = {}"` (scripts/gate.py:1).\n'
            + self.TREE
        )
        code, out = self.run_gate()
        self.assertEqual(code, 1, out)
        self.assertIn("`scripts/gate.py:1` cites by line number", out)

    def test_a_template_cited_by_line_fails_the_run(self):
        # The extensions come from the tracked files, so a .tpl is read the
        # moment the tree carries one.
        (self.root / "scripts" / "_helpers.tpl").write_text('{{- define "x" -}}\n')
        (self.root / "README.md").write_text(
            'Run `task docs`. The bands are `scripts/gate.py:"BANDS = {}"` (_helpers.tpl:1).\n'
            + self.TREE
        )
        code, out = self.run_gate()
        self.assertEqual(code, 1, out)
        self.assertIn("`_helpers.tpl:1` cites by line number", out)

    def test_too_few_quoted_citations_cannot_pass(self):
        with mock.patch.object(gate, "MIN_QUOTES", 2):
            code, out = self.run_gate()
        self.assertEqual(code, 2, out)
        self.assertIn("read only 1 quoted citation(s), fewer than the 2", out)

    def test_too_few_references_cannot_pass(self):
        with mock.patch.object(gate, "MIN_REFS", 4):
            code, out = self.run_gate()
        self.assertEqual(code, 2, out)
        self.assertIn("extracted only 3 reference(s)", out)

    def test_too_few_documents_cannot_pass(self):
        with mock.patch.object(gate, "MIN_DOCS", 3):
            code, out = self.run_gate()
        self.assertEqual(code, 2, out)
        self.assertIn("found 2 markdown file(s), fewer than the 3", out)

    def test_a_taskfile_with_no_targets_cannot_pass(self):
        (self.root / "Taskfile.yaml").write_text("version: '3'\n")
        code, out = self.run_gate()
        self.assertEqual(code, 2, out)
        self.assertIn("read no task targets", out)

    def test_a_repository_tracking_nothing_cannot_run(self):
        with tempfile.TemporaryDirectory() as empty:
            subprocess.run(["git", "init", "-q", empty], check=True)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as caught:
                gate.main(["--root", empty])
        self.assertEqual(caught.exception.code, gate.CANNOT_RUN)
        self.assertIn("reports no tracked files", out.getvalue())

    def test_without_git_the_population_is_unknown(self):
        out = io.StringIO()
        with (
            mock.patch.object(gate.shutil, "which", return_value=None),
            contextlib.redirect_stdout(out),
            self.assertRaises(SystemExit) as caught,
        ):
            gate.main(["--root", str(self.root)])
        self.assertEqual(caught.exception.code, gate.CANNOT_RUN)
        self.assertIn("git is not on PATH", out.getvalue())

    def test_a_tree_git_does_not_track_cannot_run(self):
        with tempfile.TemporaryDirectory() as bare:
            out = io.StringIO()
            with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as caught:
                gate.main(["--root", bare])
        self.assertEqual(caught.exception.code, gate.CANNOT_RUN)
        self.assertIn("Cannot run", out.getvalue())


if __name__ == "__main__":
    unittest.main()
