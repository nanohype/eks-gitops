"""Unit tests for the policy-validity gate's reading of what Kyverno said.

The gate renders every policy overlay and hands each to `kyverno apply`, whose
exit status says nothing: it exits 0 over a policy it discarded and over one it
rejected. The verdict is read out of the output instead, and every branch below
is a way that output can look like success while a policy did not load.

It also holds every rendered ImageValidatingPolicy to the digest pin, which
Kyverno accepts either way. That half is on the signature-verification path.

And it holds every policy file to the overlays, which no tool does: kustomize
and kyverno both report success over a group that has left one of its files out.

kustomize and kyverno are replaced by a stub answering the way each one does,
so nothing here reaches a tool or the network.
"""

from __future__ import annotations

import contextlib
import io
import os
import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

import yaml
from gateloader import load

gate = load("check-policy-validity")

IVPOL = {
    "apiVersion": "policies.kyverno.io/v1",
    "kind": "ImageValidatingPolicy",
    "metadata": {"name": "verify-images"},
    "spec": {"validationConfigurations": {"mutateDigest": True, "verifyDigest": True}},
}
VPOL = {
    "apiVersion": "policies.kyverno.io/v1",
    "kind": "ValidatingPolicy",
    "metadata": {"name": "require-labels"},
    "spec": {"validations": [{"expression": "true"}]},
}
MPOL = {
    "apiVersion": "policies.kyverno.io/v1",
    "kind": "MutatingPolicy",
    "metadata": {"name": "inject"},
    "spec": {},
}
CPOL = {
    "apiVersion": "kyverno.io/v1",
    "kind": "ClusterPolicy",
    "metadata": {"name": "require-labels"},
    "spec": {"rules": [{"name": "a"}, {"name": "b"}]},
}


def render(*docs) -> str:
    return yaml.safe_dump_all(docs)


def policy(name) -> dict:
    return {**VPOL, "metadata": {"name": name}}


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(["tool"], returncode, stdout, stderr)


APPLIED = (
    "Applying 3 policy rule(s) to 1 resource(s)...\npass: 0, fail: 0, warn: 0, error: 0, skip: 3\n"
)


def built(root: pathlib.Path, top: pathlib.Path) -> list[dict]:
    """The objects a kustomization's `resources` hold, each naming its file as
    kustomize names it: by its path from the kustomization that was built."""
    objects = []
    for entry in yaml.safe_load((root / "kustomization.yaml").read_text())["resources"]:
        path = root / entry
        if path.is_dir():
            objects += built(path, top)
            continue
        origin = render({"path": os.path.relpath(path, top)})
        for doc in yaml.safe_load_all(path.read_text()):
            for item in doc.get("items", [doc]):
                notes = {"config.kubernetes.io/origin": origin}
                objects.append({**item, "metadata": {**item["metadata"], "annotations": notes}})
    return objects


class Tools:
    """Stands in for subprocess.run, answering by the command's first word.

    `named` answers for a build that names the file of each object, which
    otherwise renders what the tree lists, but for the policies in `deleted`.
    """

    def __init__(self, kustomize=None, kyverno=None, named=None, deleted=()) -> None:
        self.kustomize = kustomize or completed(stdout=render(VPOL, MPOL, IVPOL))
        self.kyverno = kyverno or completed(stdout=APPLIED)
        self.named = named
        self.deleted = deleted

    def __call__(self, cmd, **_):
        if cmd[0] != "kustomize":
            return self.kyverno
        root = pathlib.Path(cmd[-1])
        if "originAnnotations" not in (root / "kustomization.yaml").read_text():
            return self.kustomize
        kept = [o for o in built(root, root) if o["metadata"]["name"] not in self.deleted]
        return self.named or completed(stdout=render(*kept))


class TheDigestPin(unittest.TestCase):
    """Valid Kyverno either way, so this gate is the one that refuses it."""

    def setUp(self):
        gate.failures.clear()

    def tearDown(self):
        gate.failures.clear()

    def test_both_fields_true_pass(self):
        gate._check_pins_digest("o", render(VPOL, IVPOL, None))
        self.assertEqual(gate.failures, [])

    def test_an_absent_field_reads_as_the_crd_default(self):
        doc = {**IVPOL, "spec": {}}
        gate._check_pins_digest("o", render(doc))
        self.assertEqual(gate.failures, [])

    def test_either_field_false_is_a_failure(self):
        for field in ("mutateDigest", "verifyDigest"):
            with self.subTest(field=field):
                gate.failures.clear()
                cfg = {"mutateDigest": True, "verifyDigest": True, field: False}
                gate._check_pins_digest(
                    "o", render({**IVPOL, "spec": {"validationConfigurations": cfg}})
                )
                self.assertEqual(len(gate.failures), 1)
                self.assertIn(f"sets {field} False", gate.failures[0])


class CountingRules(unittest.TestCase):
    """The count Kyverno's load line is compared against."""

    def test_each_cel_policy_counts_one_and_nothing_else_counts(self):
        self.assertEqual(gate.rules_in(render(VPOL, MPOL, IVPOL, {"kind": "ConfigMap"}, None)), 3)

    def test_a_legacy_policy_counts_nothing(self):
        """Kyverno 1.20 loads none of its rules."""
        self.assertEqual(gate.rules_in(render(CPOL)), 0)


class LegacyKinds(unittest.TestCase):
    """Refused offline, whatever the CLI in use would say about them."""

    def test_every_legacy_kind_is_found(self):
        docs = [
            {"apiVersion": "kyverno.io/v2", "kind": k, "metadata": {"name": "x"}}
            for k in sorted(gate.LEGACY_KINDS)
        ]
        self.assertEqual(
            gate.legacy_policies(render(*docs)), [f"{k}/x" for k in sorted(gate.LEGACY_KINDS)]
        )

    def test_a_cel_kind_or_a_same_named_kind_elsewhere_is_not_legacy(self):
        other = {"apiVersion": "example.io/v1", "kind": "Policy", "metadata": {"name": "y"}}
        self.assertEqual(gate.legacy_policies(render(VPOL, MPOL, IVPOL, other, None)), [])

    def test_a_scalar_document_is_not_a_policy(self):
        self.assertEqual(gate.rules_in("--- just a string\n"), 0)


class TheRun(unittest.TestCase):
    """main() over a policy tree in a temporary directory, with stubbed tools."""

    def setUp(self):
        gate.failures.clear()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name).resolve()
        self.policies = self.root / "policies" / "kyverno"

    def tearDown(self):
        gate.failures.clear()

    def write(self, rel, *docs):
        path = self.policies / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render(*docs))

    def lists(self, rel, *resources):
        self.write(f"{rel}/kustomization.yaml", {"resources": list(resources)})

    def overlays(self, groups=("supply-chain",), envs=gate.ENVS):
        """Groups of one policy each, in a base that every overlay takes in."""
        for group in groups:
            self.write(f"{group}/base/{group}.yaml", policy(group))
            self.lists(f"{group}/base", f"{group}.yaml")
            for env in envs:
                self.lists(f"{group}/overlays/{env}", "../../base")

    def run_main(self, tools=None):
        buf = io.StringIO()
        with (
            mock.patch.object(gate, "ROOT", self.root),
            mock.patch.object(gate, "POLICIES", self.policies),
            mock.patch.object(gate.gatelib, "require"),
            mock.patch.object(gate.gatelib.subprocess, "run", tools or Tools()),
            contextlib.redirect_stdout(buf),
        ):
            code = gate.main()
        return code, buf.getvalue()

    def test_every_overlay_accepted_passes(self):
        self.overlays(groups=("identity", "networking"))
        code, out = self.run_main()
        self.assertEqual(code, 0, out)
        self.assertIn("6 rendered overlays (2 groups x 3 environments)", out)
        self.assertIn("and 2 policy files, every one rendered for", out)

    def test_no_overlay_is_not_a_clean_run(self):
        code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("found no policy overlays", out)

    def test_an_environment_with_no_overlay_fails(self):
        """In the one group that lacks it, whatever overlays another has."""
        self.overlays(groups=("identity", "networking"))
        (self.policies / "networking/overlays/staging/kustomization.yaml").unlink()
        code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertEqual(
            out,
            "FAIL  no kustomization.yaml in policies/kyverno/networking/overlays/staging — a "
            "policy group that renders in only some environments would go unchecked.\n",
        )

    def test_a_group_whose_overlays_go_by_another_name(self):
        """kustomize would build a kustomization.yml; the gate reads one name."""
        self.overlays(groups=("identity", "networking"))
        for env in gate.ENVS:
            overlay = self.policies / "networking/overlays" / env
            (overlay / "kustomization.yaml").rename(overlay / "kustomization.yml")
        code, out = self.run_main()
        self.assertEqual(code, 1)
        self.assertEqual(out.count("networking/overlays/"), 3, out)

    def test_an_overlay_directory_without_a_kustomization_is_not_an_overlay(self):
        self.overlays()
        (self.policies / "supply-chain" / "overlays" / "notes").mkdir()
        (self.policies / "supply-chain" / "overlays" / "README.md").write_text("x\n")
        code, out = self.run_main()
        self.assertEqual(code, 0, out)

    def failing(self, says, **tools):
        self.overlays()
        code, out = self.run_main(Tools(**tools))
        self.assertEqual(code, 1, out)
        self.assertIn(says, out)

    def test_a_render_failure(self):
        self.failing("kustomize build failed", kustomize=completed(1, stderr="no base"))

    def test_an_empty_render(self):
        self.failing("rendered to nothing", kustomize=completed(stdout="\n"))

    def test_no_rule_count_printed(self):
        self.failing("printed no rule count", kyverno=completed(stdout="error: 0\n"))

    def test_fewer_rules_loaded_than_rendered(self):
        self.failing(
            "loaded only 1",
            kyverno=completed(stdout="Applying 1 policy rule(s) to 1 resource(s)\n"),
        )

    def test_zero_rules_loaded_from_a_render_carrying_none(self):
        self.failing(
            "loaded 0 policy rules",
            kustomize=completed(stdout=render({"kind": "ConfigMap"})),
            kyverno=completed(stdout="Applying 0 policy rule(s) to 1 resource(s)\n"),
        )

    def test_a_validation_message_on_stderr(self):
        self.failing(
            "Kyverno rejects this policy",
            kyverno=completed(stdout=APPLIED, stderr="spec.x: Invalid value: true: not allowed\n"),
        )

    def test_an_error_count_in_the_summary(self):
        self.failing(
            "kyverno reported errors: pass: 0, fail: 0, warn: 0, error: 1",
            kyverno=completed(
                stdout="Applying 3 policy rule(s) to 1 resource(s)\n"
                "pass: 0, fail: 0, warn: 0, error: 1, skip: 3\n"
            ),
        )

    def test_an_error_count_with_no_summary_line_reports_the_output(self):
        self.failing(
            "kyverno reported errors: Applying 3",
            kyverno=completed(stdout="Applying 3 policy rule(s) to 1 resource(s)\n"),
        )

    def test_a_legacy_policy_in_a_render(self):
        self.failing(
            "renders legacy kyverno.io policy kind(s) ClusterPolicy/require-labels",
            kustomize=completed(stdout=render(CPOL, IVPOL)),
        )

    def test_a_cel_expression_that_does_not_compile(self):
        self.failing(
            "Kyverno rejects this policy",
            kyverno=completed(
                stdout=APPLIED, stderr="failed to compile policy: ERROR: <input>:1:5\n"
            ),
        )

    def test_an_imagevalidatingpolicy_that_stops_pinning(self):
        unpinned = {**IVPOL, "spec": {"validationConfigurations": {"mutateDigest": False}}}
        self.failing(
            "sets mutateDigest False", kustomize=completed(stdout=render(VPOL, MPOL, unpinned))
        )

    def findings(self, **tools):
        """What a run fails on, one line each."""
        gate.failures.clear()
        code, out = self.run_main(Tools(**tools))
        found = [line[6:] for line in out.splitlines() if line.startswith("FAIL  ")]
        self.assertEqual(code, 1 if found else 0, out)
        return found

    def assertUndelivered(
        self, found, rel, envs="development, staging, production", what="the policy"
    ):
        self.assertRegex(
            found, f"^policies/kyverno/{rel}: the overlays for {envs} do not render {what} in"
        )

    def test_a_file_no_kustomization_lists(self):
        """Whatever kind of policy it holds, a kind Kyverno does not have included."""
        self.overlays()
        files = {"a.yaml": policy("a"), "b.yml": MPOL, "c.json": CPOL, "d.yaml": policy("d")}
        files["d.yaml"]["kind"] = "ValidatingPolcy"
        for name, doc in files.items():
            self.write(f"supply-chain/base/{name}", doc)
        for name, found in zip(files, self.findings(), strict=True):
            self.assertUndelivered(found, f"supply-chain/base/{name}")
        self.lists("supply-chain/base", "supply-chain.yaml", *files)
        self.assertEqual(self.findings(), [])

    def test_a_copy_that_only_some_overlays_take_in(self):
        """Each file is held to the overlays, not each policy: production still
        renders the policy, from a file the other two have left."""
        self.overlays()
        self.write("supply-chain/next/supply-chain.yaml", policy("supply-chain"))
        self.lists("supply-chain/next", "supply-chain.yaml")
        for env in ("development", "staging"):
            self.lists(f"supply-chain/overlays/{env}", "../../next")
        base, following = self.findings()
        self.assertUndelivered(base, "supply-chain/base/supply-chain.yaml", "development, staging")
        self.assertUndelivered(following, "supply-chain/next/supply-chain.yaml", "production")

    def test_a_policy_an_overlay_deletes(self):
        self.overlays()
        self.write("supply-chain/base/supply-chain.yaml", policy("supply-chain"), policy("b"))
        self.assertEqual(self.findings(), [])
        (found,) = self.findings(deleted=("b",))
        self.assertUndelivered(found, "supply-chain/base/supply-chain.yaml", what="all 2 policies")

    def test_a_policy_for_one_environment_is_a_file_of_its_overlay(self):
        self.overlays()
        self.write("supply-chain/overlays/staging/only.yaml", policy("only"))
        (found,) = self.findings()
        self.assertUndelivered(found, "supply-chain/overlays/staging/only.yaml", "staging")
        self.lists("supply-chain/overlays/staging", "../../base", "only.yaml")
        self.assertEqual(self.findings(), [])

    def test_an_overlay_directory_that_names_no_environment_is_for_them_all(self):
        self.overlays()
        self.write("supply-chain/overlays/enforced/strict.yaml", policy("strict"))
        self.lists("supply-chain/overlays/enforced", "strict.yaml")
        self.lists("supply-chain/overlays/staging", "../../base", "../enforced")
        (found,) = self.findings()
        self.assertUndelivered(
            found, "supply-chain/overlays/enforced/strict.yaml", "development, production"
        )

    def test_the_policies_in_a_list_count_one_by_one(self):
        """kustomize takes a List apart, one that names its kind of policy too."""
        self.overlays()
        for api, kind in (("v1", "List"), (VPOL["apiVersion"], "ValidatingPolicyList")):
            with self.subTest(kind):
                both = {"apiVersion": api, "kind": kind, "items": [policy("a"), policy("b")]}
                self.write("supply-chain/base/supply-chain.yaml", both)
                self.assertEqual(self.findings(), [])
                (found,) = self.findings(deleted=("b",))
                self.assertUndelivered(
                    found, "supply-chain/base/supply-chain.yaml", what="all 2 policies"
                )

    def test_a_file_that_holds_nothing(self):
        """What is left of a policy that is commented out, or of its fields."""
        self.overlays()
        off = self.policies / "supply-chain/base/off.yaml"
        for text in ("# kind: ValidatingPolicy\n", "{}\n"):
            with self.subTest(text):
                off.write_text(text)
                (found,) = self.findings()
                self.assertRegex(found, "^policies/kyverno/supply-chain/base/off.yaml: this file h")

    def test_a_file_that_holds_no_policy_is_held_to_no_overlay(self):
        self.overlays()
        self.write("supply-chain/overlays/staging/patch.yaml", [{"op": "remove", "path": "/x"}])
        self.write("supply-chain/overlays/staging/names.yaml", {"kind": "ConfigMap", "data": {}})
        self.write("supply-chain/overlays/staging/notes.yaml", "a sentence", ["and", "a list"])
        self.write("tests/resources.yaml", policy("a fixture of the suite"))
        self.assertEqual(self.findings(), [])

    def test_a_policy_whose_file_kustomize_does_not_name(self):
        """As it does not once a patch has replaced the policy's annotations."""
        self.overlays()
        for notes in (None, {"config.kubernetes.io/origin": "configuredIn: x\n"}):
            with self.subTest(notes):
                doc = {**VPOL, "metadata": {"name": "x", "annotations": notes}}
                (found,) = self.findings(named=completed(stdout=render(doc)))
                self.assertUndelivered(found, "supply-chain/base/supply-chain.yaml")

    def test_a_kustomize_that_cannot_name_the_files_cannot_run(self):
        self.overlays()
        refusal = completed(1, stderr='unknown field "buildMetadata"')
        with mock.patch("builtins.print") as said, self.assertRaises(SystemExit) as stop:
            self.run_main(Tools(named=refusal))
        self.assertEqual(stop.exception.code, gate.gatelib.CANNOT_RUN)
        self.assertIn('unknown field "buildMetadata"', said.call_args.args[0])

    def test_a_temporary_directory_behind_a_link(self):
        """macOS keeps its own behind one, and `..` leaves the directory linked to."""
        self.overlays()
        (self.root / "a/b/c").mkdir(parents=True)
        (self.root / "tmp").symlink_to(self.root / "a/b/c")
        with mock.patch.object(tempfile, "tempdir", str(self.root / "tmp")):
            self.assertEqual(self.findings(), [])

    def test_an_overlay_that_does_not_build_is_the_only_finding(self):
        self.overlays()
        self.write("supply-chain/base/unlisted.yaml", policy("unlisted"))
        found = self.findings(kustomize=completed(1, stderr="no base"))
        self.assertEqual(len(found), 3)
        self.assertNotIn("unlisted", str(found))

    def test_a_tree_with_no_policy_file_is_not_a_clean_run(self):
        self.overlays()
        self.write("supply-chain/base/supply-chain.yaml", {"kind": "X", "metadata": {"name": "x"}})
        (found,) = self.findings()
        self.assertIn("found no policy file under policies/kyverno/", found)


if __name__ == "__main__":
    unittest.main()
