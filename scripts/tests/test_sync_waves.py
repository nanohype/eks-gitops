"""Unit tests for the sync-wave gate.

`_category` decides which band an Application is checked against. If it returns
None for something it should classify, that Application is silently unchecked —
the gate reports success having examined nothing about it. The CRD-consumer
assertion decides whether an Application that renders another Application's
custom resources can wait for their CRDs, and `--rendered` holds the record it
reads to what the fleet renders.
"""

from __future__ import annotations

import contextlib
import io
import json
import math
import pathlib
import re
import subprocess
import sys
import tempfile
import types
import unittest
from typing import Any
from unittest import mock

import yaml
from gateloader import load

sw = load("check-sync-waves")

PROTECTED: dict[str, Any] = {
    "syncOptions": ["ServerSideApply=true", sw.SKIP_DRY_RUN],
    "retry": sw.CONSUMER_RETRY,
}


def appset(policy: dict[str, Any] | None = None, patch: str | None = None) -> dict[str, Any]:
    """An ApplicationSet whose template carries `policy` as its syncPolicy."""
    spec: dict[str, Any] = {"template": {"spec": {"syncPolicy": policy or {}}}}
    if patch is not None:
        spec["templatePatch"] = patch
    return {"kind": "ApplicationSet", "spec": spec}


def quiet(fn, *args, **kwargs):
    """Call `fn` with its stdout and stderr swallowed; (result, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        result = fn(*args, **kwargs)
    return result, out.getvalue(), err.getvalue()


class CategoryFromPath(unittest.TestCase):
    def test_derived_from_addons_path(self):
        self.assertEqual(sw._category("anything.yaml", "addons/networking/cilium"), "networking")

    def test_path_wins_over_file_mapping(self):
        # An appset listed in FILE_CATEGORY still classifies per-element by path,
        # which is what lets one ApplicationSet span two categories safely.
        self.assertEqual(
            sw._category("addons-agent-operator.yaml", "addons/operations/goldilocks-resources"),
            "operations",
        )

    def test_falls_back_to_file_mapping(self):
        self.assertEqual(sw._category("kyverno-policies.yaml", None), "policies")

    def test_unknown_file_without_path_is_none(self):
        self.assertIsNone(sw._category("not-a-known-appset.yaml", None))

    def test_a_path_outside_addons_falls_back_too(self):
        self.assertEqual(sw._category("dashboards.yaml", "dashboards/base"), "apps")


class BandsAreCoherent(unittest.TestCase):
    def test_every_primary_category_has_a_band(self):
        for category, _ in sw.PRIMARY_ORDER:
            self.assertIn(category, sw.BANDS, f"{category} is ordered but unbanded")

    def test_bands_are_lo_le_hi(self):
        for name, (lo, hi) in sw.BANDS.items():
            self.assertLessEqual(lo, hi, f"{name} band is inverted")

    def test_file_category_targets_are_real_bands(self):
        for f, category in sw.FILE_CATEGORY.items():
            self.assertIn(category, sw.BANDS, f"{f} maps to unbanded {category!r}")


class TheCheckedSequenceIsTheDocumentedOne(unittest.TestCase):
    """Assertion A checks the category sequence its docstring states.

    The docstring named eight categories ending in apps while PRIMARY_ORDER held
    seven, so an apps ApplicationSet moved ahead of argo-platform still passed.
    """

    def test_the_docstring_names_the_checked_categories_in_order(self):
        stated = re.search(r"documented\s+sequence:\s+(.+?)\.\s", sw.__doc__ or "", re.DOTALL)
        if stated is None:
            self.fail("assertion A's docstring no longer states the sequence it checks")
        self.assertEqual(
            [name.strip() for name in stated.group(1).split(",")],
            [category for category, _ in sw.PRIMARY_ORDER],
        )


class PolicyCRDsPrecedeThePolicies(unittest.TestCase):
    """Every kind the kyverno-policies Applications render comes from the
    kyverno chart, so its group must be an edge the gate holds."""

    def test_every_rendered_policy_group_is_a_recorded_edge(self):
        root = pathlib.Path(__file__).resolve().parent.parent.parent / "policies" / "kyverno"
        groups = set()
        for path in root.glob("*/base/*.yaml"):
            for doc in yaml.safe_load_all(path.read_text()):
                if isinstance(doc, dict) and "/" in str(doc.get("apiVersion", "")):
                    group = doc["apiVersion"].split("/")[0]
                    if group != "kustomize.config.k8s.io":
                        groups.add(group)
        self.assertTrue(groups, "no policy manifest was read")
        held = {
            edge.group for edge in sw.CRD_PRECEDENCE if "kyverno-policies.yaml" in edge.consumers
        }
        self.assertEqual(groups - held, set())


class Durations(unittest.TestCase):
    """Argo CD reads a backoff duration as seconds when bare, else as Go does."""

    def test_the_forms_argo_cd_reads(self):
        for text, seconds in {
            "5s": 5.0,
            "3m": 180.0,
            "1h": 3600.0,
            "1m30s": 90.0,
            "1.5m": 90.0,
            "500ms": 0.5,
            "250us": 0.00025,
            "100ns": 1e-7,
            "7": 7.0,
            7: 7.0,
        }.items():
            with self.subTest(text=text):
                self.assertAlmostEqual(sw.go_duration(text), seconds)

    def test_what_argo_cd_refuses(self):
        for text in ("", "5 s", "5x", "-5s", "s", "1.5"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                sw.go_duration(text)


class RetryBudget(unittest.TestCase):
    """Retry n waits duration * factor^n, from n = 0, capped at maxDuration."""

    def test_ten_retries_are_about_seventeen_minutes(self):
        # The bounded retry consumers carried before they retried without end.
        retry = {"limit": 10, "backoff": {"duration": "5s", "factor": 2, "maxDuration": "3m"}}
        self.assertEqual(sw.retry_budget(retry), 1035)

    def test_the_five_retries_every_appset_carried(self):
        retry = {"limit": 5, "backoff": {"duration": "5s", "factor": 2, "maxDuration": "3m"}}
        self.assertEqual(sw.retry_budget(retry), 155)

    def test_no_retries_wait_nothing(self):
        self.assertEqual(sw.retry_budget({**sw.CONSUMER_RETRY, "limit": 0}), 0)

    def test_a_negative_limit_retries_without_end(self):
        self.assertEqual(sw.retry_budget({**sw.CONSUMER_RETRY, "limit": -1}), math.inf)

    def test_a_cap_of_zero_caps_nothing(self):
        retry = {"limit": 3, "backoff": {"duration": "5s", "factor": 2, "maxDuration": "0s"}}
        self.assertEqual(sw.retry_budget(retry), 5 + 10 + 20)

    def test_an_unstated_field_is_not_guessed(self):
        with self.assertRaises(KeyError):
            sw.retry_budget({"limit": 10, "backoff": {"duration": "5s", "factor": 2}})

    def test_a_retry_without_end_states_its_backoff_too(self):
        # Its cap is how often it tries, so it is read before the limit ends the sum.
        with self.assertRaises(KeyError):
            sw.retry_budget({"limit": -1})
        backoff = {"duration": "5x", "factor": 2, "maxDuration": "3m"}
        with self.assertRaises(ValueError):
            sw.retry_budget({"limit": -1, "backoff": backoff})


class ConsumerProblems(unittest.TestCase):
    def test_a_protected_consumer_has_none(self):
        self.assertEqual(sw.consumer_problems("a.yaml", appset(PROTECTED)), [])

    def test_a_consumer_without_the_dry_run_skip(self):
        problems = sw.consumer_problems("a.yaml", appset({**PROTECTED, "syncOptions": []}))
        self.assertEqual(len(problems), 1)
        self.assertIn(sw.SKIP_DRY_RUN, problems[0])

    def test_a_consumer_with_the_old_retry(self):
        retry = {"limit": 5, "backoff": {"duration": "5s", "factor": 2, "maxDuration": "3m"}}
        problems = sw.consumer_problems("a.yaml", appset({**PROTECTED, "retry": retry}))
        self.assertEqual(len(problems), 1)
        self.assertIn("retries for 155s in all and then stops", problems[0])

    def test_a_consumer_with_the_bounded_retry_it_carried(self):
        retry = {"limit": 10, "backoff": {"duration": "5s", "factor": 2, "maxDuration": "3m"}}
        problems = sw.consumer_problems("a.yaml", appset({**PROTECTED, "retry": retry}))
        self.assertEqual(len(problems), 1)
        self.assertIn("retries for 1035s in all and then stops", problems[0])
        self.assertIn("limit -1, refresh", problems[0])

    def test_a_consumer_with_no_retry_at_all(self):
        problems = sw.consumer_problems("a.yaml", appset({"syncOptions": [sw.SKIP_DRY_RUN]}))
        self.assertEqual(len(problems), 1)
        self.assertIn("retries for 0s", problems[0])

    def test_a_consumer_retrying_without_end_on_another_backoff(self):
        # Without end, the cap is how often a consumer tries: none lets the waits
        # grow without bound, and a day's keeps a consumer waiting a day.
        for field, value in (
            ("maxDuration", "0"),
            ("maxDuration", "24h"),
            ("duration", "1m"),
            ("factor", 3),
        ):
            backoff = {**sw.CONSUMER_RETRY["backoff"], field: value}
            retry = {**sw.CONSUMER_RETRY, "backoff": backoff}
            problems = sw.consumer_problems("a.yaml", appset({**PROTECTED, "retry": retry}))
            self.assertEqual(len(problems), 1, (field, value))
            self.assertIn("retries without end on the backoff", problems[0])
            self.assertIn(f"{field!r}: {value!r}", problems[0])

    def test_the_consumer_backoff_is_read_as_argo_cd_reads_it(self):
        backoff = {"duration": "5000ms", "factor": 2.0, "maxDuration": "180s"}
        retry = {**sw.CONSUMER_RETRY, "backoff": backoff}
        problems = sw.consumer_problems("a.yaml", appset({**PROTECTED, "retry": retry}))
        self.assertEqual(problems, [])

    def test_a_retry_argo_cd_cannot_read(self):
        problems = sw.consumer_problems(
            "a.yaml",
            appset({"syncOptions": [], "retry": {"limit": 10, "backoff": {"duration": "x"}}}),
        )
        self.assertEqual(len(problems), 2)
        self.assertIn(sw.SKIP_DRY_RUN, problems[0])
        self.assertIn("does not state limit, duration, factor and maxDuration", problems[1])

    def test_a_template_patch_writing_the_retry_cannot_be_judged(self):
        problems = sw.consumer_problems(
            "a.yaml", appset(PROTECTED, patch="spec:\n  syncPolicy:\n    retry: {}\n")
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("templatePatch writes syncPolicy retry, which replaces", problems[0])

    def test_a_template_patch_writing_both_protections(self):
        patch = "spec:\n  syncPolicy:\n    syncOptions: []\n    retry: {limit: 1}\n"
        problems = sw.consumer_problems("a.yaml", appset(PROTECTED, patch=patch))
        self.assertIn("writes syncPolicy retry and syncOptions", problems[0])

    def test_a_template_patch_setting_only_prune_is_read_through(self):
        # addons-ai-platform.yaml's: a strategic merge that names automated.prune
        # leaves syncOptions and retry as the template has them.
        patch = "spec:\n  syncPolicy:\n    automated:\n      prune: {{ .autoPrune }}\n"
        self.assertEqual(sw.consumer_problems("a.yaml", appset(PROTECTED, patch=patch)), [])
        unprotected = sw.consumer_problems("a.yaml", appset({}, patch=patch))
        self.assertEqual(len(unprotected), 2)

    def test_a_template_patch_whose_keys_depend_on_its_render(self):
        for patch in (
            "spec:\n  syncPolicy:\n{{ toYaml .policy | indent 4 }}\n",
            "spec:\n  syncPolicy:\n    syncOptions:\n      - {{ .option }}\n",
            "spec:\n  syncPolicy:\n    automated:\n      prune: {{ .autoPrune | default true }}\n",
        ):
            problems = sw.consumer_problems("a.yaml", appset(PROTECTED, patch=patch))
            self.assertIn("depends on what it renders", problems[0], patch)

    def test_a_template_patch_that_removes_or_is_not_a_policy(self):
        for patch in (
            "spec:\n  syncPolicy: null\n",
            "spec:\n  syncPolicy: [a]\n",
            "spec: null\n",
            "- a list\n",
            "spec: [\n",
        ):
            problems = sw.consumer_problems("a.yaml", appset(PROTECTED, patch=patch))
            self.assertIn("depends on what it renders", problems[0], patch)

    def test_an_empty_template_patch_is_read_through(self):
        self.assertEqual(sw.patched_policy_keys(""), set())
        self.assertEqual(sw.patched_policy_keys("spec:\n  project: p\n"), set())

    def test_a_template_patch_elsewhere_is_read_through(self):
        self.assertEqual(
            sw.consumer_problems("a.yaml", appset(PROTECTED, patch="metadata:\n  labels: {}\n")),
            [],
        )

    def test_an_appset_with_no_spec(self):
        self.assertEqual(len(sw.consumer_problems("a.yaml", {})), 2)


class PatchedPolicyKeys(unittest.TestCase):
    """Every choice of arms at a conditional is read as a rendering of its own."""

    # The shape addons-bootstrap.yaml and addons-operations-helm.yaml carry.
    POD_SECURITY = (
        '{{- if hasKey . "podSecurity" }}\n'
        "spec:\n"
        "  syncPolicy:\n"
        "    managedNamespaceMetadata:\n"
        "      labels:\n"
        "        pod-security.kubernetes.io/enforce: {{ .podSecurity }}\n"
        "        pod-security.kubernetes.io/enforce-version: v1.36\n"
        "{{- end }}\n"
    )

    def test_a_patch_a_conditional_wraps(self):
        self.assertEqual(sw.patched_policy_keys(self.POD_SECURITY), {"managedNamespaceMetadata"})
        self.assertEqual(
            sw.patched_policy_keys(self.POD_SECURITY.replace("{{-", "{{")),
            {"managedNamespaceMetadata"},
        )

    def test_the_keys_are_those_any_arm_writes(self):
        patch = (
            "spec:\n  syncPolicy:\n"
            "{{- if .a }}\n    automated: {}\n"
            "{{- else if .b }}\n    retry: {}\n"
            "{{- else   if .c }}\n    syncOptions: []\n"
            "{{- else }}\n    managedNamespaceMetadata: {}\n"
            "{{- end }}\n"
        )
        self.assertEqual(
            sw.patched_policy_keys(patch),
            {"automated", "retry", "syncOptions", "managedNamespaceMetadata"},
        )

    def test_each_arm_is_parsed_on_its_own(self):
        # Two arms that each write a whole spec: read together, the second spec
        # would replace the first.
        patch = (
            "{{- if .a }}\nspec:\n  syncPolicy:\n    retry: {}\n"
            "{{- else }}\nspec:\n  syncPolicy:\n    automated: {}\n{{- end }}\n"
        )
        self.assertEqual(sw.patched_policy_keys(patch), {"retry", "automated"})

    def test_an_arm_left_out_can_move_the_lines_after_it(self):
        # Without the arm, retry sits under syncPolicy rather than under other.
        patch = (
            "spec:\n  syncPolicy:\n    automated: {}\n"
            "{{- if .x }}\n  other:\n{{- end }}\n"
            "    retry: {limit: -1}\n"
        )
        self.assertEqual(sw.patched_policy_keys(patch), {"automated", "retry"})

    def test_conditionals_inside_an_arm(self):
        patch = (
            "{{- if .a }}\n{{if .b}}\nspec:\n  syncPolicy:\n    retry: {}\n{{end}}\n{{- end }}\n"
        )
        self.assertEqual(sw.patched_policy_keys(patch), {"retry"})

    def test_an_arm_that_is_not_a_policy(self):
        patch = "spec:\n  syncPolicy:\n    automated: {}\n{{- if .x }}\n  syncPolicy: null\n{{- end }}\n"
        self.assertIsNone(sw.patched_policy_keys(patch))

    def test_what_is_not_read_as_a_conditional(self):
        for patch in (
            "{{- if .x -}}\nspec: {}\n{{- end }}\n",
            "{{- if .x }}\nspec: {}\n{{- else -}}\n{{- end }}\n",
            "{{- if .x }}\nspec: {}\n{{- end -}}\n",
            "{{- range .xs }}\nspec: {}\n{{- end }}\n",
            "{{- with .x }}\nspec: {}\n{{- end }}\n",
            "{{/* a comment */}}\nspec: {}\n",
            "{{ if .x }}{{ .y }}\nspec: {}\n{{ end }}\n",
        ):
            with self.subTest(patch=patch):
                self.assertIsNone(sw.patched_policy_keys(patch))

    def test_a_conditional_that_does_not_close(self):
        for patch in (
            "{{- if .x }}\nspec: {}\n",
            "spec: {}\n{{- end }}\n",
            "spec: {}\n{{- else if .y }}\n",
            "{{ else }}\n",
            "{{ if .x }}\n{{ else }}\n{{ else }}\n{{ end }}\n",
            "{{ if .x }}\n{{ else }}\n{{ else if .y }}\n{{ end }}\n",
        ):
            with self.subTest(patch=patch):
                self.assertIsNone(sw.patched_policy_keys(patch))

    def test_the_renderings_read(self):
        def conditionals(n: int) -> str:
            arms = "".join(f"{{{{- if .x{i} }}}}\n    k{i}: v\n{{{{- end }}}}\n" for i in range(n))
            return "spec:\n  syncPolicy:\n    automated: {}\n" + arms

        self.assertEqual(sw.PATCH_RENDERINGS_READ, 2**8)
        self.assertEqual(
            sw.patched_policy_keys(conditionals(8)), {"automated"} | {f"k{i}" for i in range(8)}
        )
        self.assertIsNone(sw.patched_policy_keys(conditionals(9)))
        nested = "{{- if .a }}\n" + conditionals(9) + "{{- end }}\n"
        self.assertIsNone(sw.patched_policy_keys(nested))


class RefreshProblems(unittest.TestCase):
    """E: every ApplicationSet whose Applications retry without end refreshes."""

    def test_a_retry_without_end_that_refreshes(self):
        problems, lines = sw.refresh_problems({"a.yaml": appset(PROTECTED)})
        self.assertEqual(problems, [])
        self.assertEqual(lines, ["  ok          a.yaml retries without end, with refresh"])

    def test_a_retry_without_end_that_does_not(self):
        for retry in ({**sw.CONSUMER_RETRY, "refresh": False}, {"limit": -1}):
            with self.subTest(retry=retry):
                problems, lines = sw.refresh_problems({"a.yaml": appset({"retry": retry})})
                self.assertEqual(len(problems), 1)
                self.assertIn("retries without end and without refresh", problems[0])
                self.assertEqual(
                    lines, ["  CONFLICT    a.yaml retries without end, without refresh"]
                )

    def test_a_retry_that_ends_needs_no_refresh(self):
        for limit in (0, 5, "5"):
            retry = {**sw.CONSUMER_RETRY, "limit": limit, "refresh": False}
            with self.subTest(limit=limit):
                self.assertEqual(
                    sw.refresh_problems({"a.yaml": appset({"retry": retry})}), ([], [])
                )

    def test_no_retry_or_no_limit_is_not_one_without_end(self):
        for policy in (
            {},
            {"retry": "x"},
            {"retry": {"backoff": {"duration": "5s"}}},
            {"retry": {"limit": "x"}},
            {"retry": {"limit": None}},
        ):
            with self.subTest(policy=policy):
                self.assertEqual(sw.refresh_problems({"a.yaml": appset(policy)}), ([], []))
        self.assertEqual(sw.refresh_problems({"a.yaml": {}}), ([], []))

    def test_a_template_patch_writing_the_retry(self):
        patch = "{{- if .x }}\nspec:\n  syncPolicy:\n    retry: {limit: -1}\n{{- end }}\n"
        problems, lines = sw.refresh_problems({"a.yaml": appset(PROTECTED, patch=patch)})
        self.assertEqual(len(problems), 1)
        self.assertIn("templatePatch writes syncPolicy retry, which replaces", problems[0])
        self.assertEqual(lines, ["  CONFLICT    a.yaml: its templatePatch writes the retry"])

    def test_a_template_patch_that_cannot_be_read(self):
        patch = "spec:\n  syncPolicy:\n{{ toYaml .policy | indent 4 }}\n"
        problems, lines = sw.refresh_problems({"a.yaml": appset(PROTECTED, patch=patch)})
        self.assertEqual(len(problems), 1)
        self.assertIn("depends on what it renders", problems[0])
        self.assertEqual(lines, ["  CONFLICT    a.yaml: its templatePatch cannot be read"])

    def test_a_template_patch_writing_other_keys_is_read_through(self):
        patch = PatchedPolicyKeys.POD_SECURITY
        unbounded = {"retry": {"limit": -1}}
        problems, _ = sw.refresh_problems({"a.yaml": appset(unbounded, patch=patch)})
        self.assertIn("retries without end and without refresh", problems[0])
        self.assertEqual(sw.refresh_problems({"a.yaml": appset(PROTECTED, patch=patch)})[0], [])

    def test_every_appset_is_read_in_name_order(self):
        docs = {"b.yaml": appset({"retry": {"limit": -1}}), "a.yaml": appset(PROTECTED)}
        _, lines = sw.refresh_problems(docs)
        self.assertEqual([line.split()[1] for line in lines], ["a.yaml", "b.yaml"])


class CrdProblems(unittest.TestCase):
    WAVES = {"p.yaml": 1, "c.yaml": 5, "d.yaml": 5, "x-crds.yaml": 0}

    def judge(self, edges, waves=None, docs=None):
        if docs is None:
            docs = {"c.yaml": appset(PROTECTED), "d.yaml": appset(PROTECTED)}
        return sw.crd_problems(edges, self.WAVES if waves is None else waves, docs)

    def test_a_held_edge(self):
        problems, lines = self.judge(
            [
                sw.CrdEdge("g.io", "p.yaml", {"c.yaml": "renders a G"}),
                sw.CrdEdge("h.io", "x-crds.yaml", note="nothing renders an H yet"),
            ]
        )
        self.assertEqual(problems, [])
        self.assertTrue(any(line.startswith("  ok          g.io") for line in lines))
        self.assertTrue(any(line.startswith("  none        h.io") for line in lines))
        self.assertTrue(
            any("c.yaml sets SkipDryRunOnMissingResource=true" in line for line in lines)
        )

    def test_a_consumer_created_with_its_provider(self):
        problems, _ = self.judge(
            [
                sw.CrdEdge("g.io", "p.yaml", {"c.yaml": "renders a G"}),
                sw.CrdEdge("h.io", "x-crds.yaml", note="n"),
            ],
            waves={**self.WAVES, "c.yaml": 1},
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("is not created after p.yaml (wave 1)", problems[0])

    def test_a_crd_appset_that_provides_nothing(self):
        problems, lines = self.judge([sw.CrdEdge("g.io", "p.yaml", {"c.yaml": "renders a G"})])
        self.assertEqual(len(problems), 1)
        self.assertIn("x-crds.yaml installs CRDs but provides no group", problems[0])
        self.assertIn("  UNDECLARED  x-crds.yaml", lines)

    def test_names_that_are_not_annotated_appsets(self):
        problems, _ = self.judge(
            [
                sw.CrdEdge("g.io", "gone.yaml", {"c.yaml": "renders a G"}),
                sw.CrdEdge("h.io", "x-crds.yaml", {"gone.yaml": "renders an H"}),
            ]
        )
        self.assertEqual(len(problems), 2)
        self.assertIn("provider gone.yaml (g.io) is not an ApplicationSet", problems[0])
        self.assertIn("consumer gone.yaml named for h.io is not an ApplicationSet", problems[1])

    def test_an_empty_edge_must_say_why(self):
        problems, _ = self.judge([sw.CrdEdge("h.io", "x-crds.yaml")])
        self.assertEqual(len(problems), 1)
        self.assertIn("gives no reason", problems[0])

    def test_a_consumer_is_judged_once_whatever_its_edges(self):
        problems, _ = self.judge(
            [
                sw.CrdEdge("g.io", "p.yaml", {"c.yaml": "renders a G"}),
                sw.CrdEdge("h.io", "x-crds.yaml", {"c.yaml": "renders an H"}),
            ],
            docs={"c.yaml": appset({})},
        )
        self.assertEqual(len(problems), 2)  # the dry-run skip and the retry, once each


class VersionLock(unittest.TestCase):
    """A CRD source split from a controller's chart moves with the chart."""

    LOCK = {
        "appset": "chart.yaml",
        "chart": "wf",
        "chart_version": "2.0.0",
        "app_version": "v4.0.0",
    }

    def problems(self, chart_version: str, crd_revision: str, chart: str = "wf"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        source = {
            "repoURL": "https://github.com/argoproj/argo-workflows",
            "targetRevision": crd_revision,
        }
        crds = {"spec": {"template": {"spec": {"source": source}}}}
        (root / "crds.yaml").write_text(yaml.safe_dump(crds))
        pin = {"chart": chart, "targetRevision": chart_version}
        (root / "chart.yaml").write_text(
            yaml.safe_dump({"spec": {"template": {"spec": {"sources": [pin]}}}})
        )
        edge = sw.CrdEdge("argoproj.io", "crds.yaml", {"c.yaml": "e"}, version_lock=self.LOCK)
        lines: list[str] = []
        with mock.patch.object(sw, "APPSET_DIR", root):
            return sw.version_lock_problems(edge, lines), lines

    def test_the_pair_moves_together(self):
        problems, lines = self.problems("2.0.0", "v4.0.0")
        self.assertEqual(problems, [])
        self.assertIn("tracks wf 2.0.0", lines[0])

    def test_a_chart_bump_without_its_crds(self):
        problems, _ = self.problems("2.1.0", "v4.0.0")
        self.assertIn("record its appVersion here", problems[0])

    def test_crds_at_another_tag(self):
        problems, _ = self.problems("2.0.0", "v4.1.0")
        self.assertIn("different generations", problems[0])

    def test_a_chart_that_is_not_pinned(self):
        problems, _ = self.problems("2.0.0", "v4.0.0", chart="other")
        self.assertIn("the lock cannot be evaluated", problems[0])

    def test_an_edge_with_no_lock(self):
        self.assertEqual(sw.version_lock_problems(sw.CrdEdge("g.io", "p.yaml"), []), [])

    def test_a_crd_source_that_is_not_git(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = pathlib.Path(tmp.name) / "crds.yaml"
        source = {"repoURL": "oci://registry/crds", "targetRevision": "v1"}
        path.write_text(yaml.safe_dump({"spec": {"template": {"spec": {"sources": [source]}}}}))
        self.assertIsNone(sw._target_revision(path))


class ChartLocks(unittest.TestCase):
    """A controller chart and its CRD-only chart are one release."""

    def appset_dir(self, controller_version, crds_version, crds_chart="gateway-crds-helm"):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        doc = {
            "kind": "ApplicationSet",
            "spec": {
                "template": {"spec": {"sources": [{"chart": "{{ .chart }}"}]}},
                "generators": [
                    {
                        "list": {
                            "elements": [
                                {"chart": "gateway-helm", "chartVersion": controller_version},
                                {"chart": crds_chart, "chartVersion": crds_version},
                            ]
                        }
                    }
                ],
            },
        }
        (root / "a.yaml").write_text(yaml.safe_dump(doc))
        return root

    def locks(self, root):
        with (
            mock.patch.object(sw, "APPSET_DIR", root),
            mock.patch.object(sw, "CHART_LOCKS", [("a.yaml", "gateway-helm", "gateway-crds-helm")]),
        ):
            return sw.chart_locks()

    def test_a_pair_at_one_version_holds(self):
        self.assertEqual(self.locks(self.appset_dir("1.10.0", "1.10.0")), [])

    def test_a_pair_bumped_on_one_side_is_a_finding(self):
        problems = self.locks(self.appset_dir("1.11.0", "1.10.0"))
        self.assertEqual(len(problems), 1)
        self.assertIn("gateway-helm 1.11.0 but gateway-crds-helm 1.10.0", problems[0])

    def test_a_pair_missing_one_side_cannot_be_evaluated(self):
        problems = self.locks(self.appset_dir("1.10.0", "1.10.0", crds_chart="other"))
        self.assertEqual(len(problems), 1)
        self.assertIn("gateway-crds-helm not pinned", problems[0])

    def test_every_lock_names_charts_the_catalog_pins(self):
        self.assertEqual(sw.chart_locks(), [])


class SinglePath(unittest.TestCase):
    @staticmethod
    def spec(source: dict) -> dict:
        return {"template": {"spec": {"sources": [source]}}}

    def test_from_a_values_file(self):
        source = {"helm": {"valueFiles": ["$values/addons/x/y/values.yaml"]}}
        self.assertEqual(sw._single_path(self.spec(source)), "addons/x/y")

    def test_from_a_literal_path(self):
        self.assertEqual(sw._single_path(self.spec({"path": "dashboards/base"})), "dashboards/base")

    def test_an_environment_values_file_names_no_path(self):
        source = {"helm": {"valueFiles": ["$values/addons/x/y/values-dev.yaml"]}, "path": "a/b"}
        self.assertEqual(sw._single_path(self.spec(source)), "a/b")

    def test_a_templated_path_names_nothing(self):
        self.assertIsNone(sw._single_path(self.spec({"path": "{{ .path }}"})))


class TheCatalogItself(unittest.TestCase):
    """The offline half passes over the catalog this suite ships with."""

    def test_every_assertion_holds(self):
        code, out, err = quiet(sw.check_offline)
        self.assertEqual(code, 0, err)
        self.assertIn("Applications respect the documented wave ordering", out)

    def test_every_recorded_consumer_is_protected(self):
        cat = sw.read_catalog(sw.APPSET_DIR)
        consumers = {c for e in sw.CRD_PRECEDENCE for c in e.consumers}
        self.assertTrue(consumers)
        for consumer in consumers:
            self.assertEqual(sw.consumer_problems(consumer, cat.docs[consumer]), [], consumer)


class OfflineAssertions(unittest.TestCase):
    """A, B and the README table, over a catalog written for each case."""

    def catalog(self, *docs: tuple[str, dict]) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        for name, doc in docs:
            (root / name).write_text(yaml.safe_dump(doc))
        return root

    @staticmethod
    def doc(wave: int | None, elements: list[dict] | None = None, path: str | None = None) -> dict:
        meta: dict[str, Any] = {}
        if wave is not None:
            meta["annotations"] = {sw.WAVE_ANNOTATION: str(wave)}
        sources = [{"path": path}] if path else []
        spec: dict[str, Any] = {"template": {"spec": {"sources": sources}}}
        if elements is not None:
            spec["generators"] = [{"list": {"elements": elements}}]
        return {"kind": "ApplicationSet", "metadata": meta, "spec": spec}

    def test_a_field_a_clusters_generator_ahead_of_the_list_sets_is_the_clusters(self):
        # A matrix merges its second generator's parameters under its first's, so
        # behind a clusters member a template reads the cluster's name, not the
        # element's: one name per cluster, and the tables name the ApplicationSet.
        # Ahead of the clusters member, the element's own name is the name.
        def matrix(*members: dict) -> dict:
            doc = self.doc(40)
            doc["spec"]["generators"] = [{"matrix": {"generators": list(members)}}]
            doc["spec"]["template"]["metadata"] = {"name": "{{ .name }}"}
            return doc

        listed = {"list": {"elements": [{"name": "velero", "syncWave": "40", "path": "a/x/v"}]}}
        root = self.catalog(
            ("behind.yaml", matrix({"clusters": {}}, listed)),
            ("ahead.yaml", matrix(listed, {"clusters": {}})),
        )
        self.assertEqual(sw.read_catalog(root).applications, [("velero", 40), ("behind", 40)])

    def test_every_application_is_named_as_argo_cd_names_it(self):
        listed = self.doc(40, [{"appName": "velero", "syncWave": "40", "path": "addons/x/velero"}])
        listed["spec"]["template"]["metadata"] = {"name": "{{ .appName }}"}
        literal = self.doc(5, path="addons/operations/karpenter")
        literal["spec"]["template"]["metadata"] = {"name": "karpenter"}
        per_path = self.doc(100, path="tenants")
        per_path["spec"]["template"]["metadata"] = {"name": "t-{{ .path.basename }}"}
        root = self.catalog(("a.yaml", listed), ("b.yaml", literal), ("portal.yaml", per_path))
        self.assertEqual(
            sw.read_catalog(root).applications, [("velero", 40), ("karpenter", 5), ("portal", 100)]
        )

    def test_read_catalog_classifies_every_shape(self):
        root = self.catalog(
            ("a.yaml", self.doc(40, [{"path": "addons/operations/velero", "syncWave": "40"}])),
            ("b.yaml", self.doc(60, path="dashboards/base")),
            ("c.yaml", self.doc(None, path="somewhere/else")),
            ("d.yaml", {"kind": "ConfigMap"}),
            ("e.yaml", {}),
        )
        cat = sw.read_catalog(root)
        self.assertEqual(cat.appset_waves, {"a.yaml": 40, "b.yaml": 60})
        self.assertEqual(
            cat.apps, [("a.yaml", "operations", "velero", 40), ("b.yaml", "", "base", 60)]
        )
        self.assertEqual(cat.unannotated, ["c.yaml"])

    def test_categories_that_go_backwards(self):
        waves = {primary: 10 * i for i, (_, primary) in enumerate(sw.PRIMARY_ORDER)}
        waves["addons-security.yaml"] = 0
        del waves["dashboards.yaml"]
        problems, out, _ = quiet(sw.category_problems, waves)
        self.assertEqual(len(problems), 2)
        self.assertIn("security (wave 0) is created before networking (wave 10)", problems[0])
        self.assertIn("primary appset dashboards.yaml not found", problems[1])
        self.assertIn("CONFLICT", out)

    def test_bands(self):
        apps = [
            ("a.yaml", "operations", "karpenter", 5),
            ("a.yaml", "operations", "velero", 0),
            ("a.yaml", "", "mystery", 7),
            ("a.yaml", "nowhere", "thing", 7),
            ("a.yaml", "operations", "keda", sw.BANDS["operations"][0]),
        ]
        problems, out, _ = quiet(sw.band_problems, apps)
        self.assertEqual(len(problems), 3)
        lo, hi = sw.BANDS["operations"]
        self.assertIn(f"velero wave 0 outside operations band [{lo}, {hi}]", problems[0])
        self.assertIn("cannot classify addon 'mystery'", problems[1])
        self.assertIn("category 'nowhere' has no documented wave band", problems[2])
        self.assertIn("documented exception", out)

    def test_a_wave_table_that_drifted_fails_the_run(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        readme = pathlib.Path(tmp.name) / "README.md"
        text = sw.README.read_text(encoding="utf-8")
        readme.write_text(text.replace("`metrics-server`, `reloader`", "`metrics-server`", 1))
        with mock.patch.object(sw, "WAVE_TABLES", (readme,)):
            code, out, err = quiet(sw.check_offline)
        self.assertEqual(code, 1)
        self.assertIn("CONFLICT  README.md", out)
        self.assertIn("README.md leaves out `reloader`, which syncs at 2", err)

    def test_a_failing_catalog_fails_the_run(self):
        root = self.catalog(("c.yaml", self.doc(None, path="somewhere/else")))
        with mock.patch.object(sw, "APPSET_DIR", root), mock.patch.object(sw, "CHART_LOCKS", []):
            code, _, err = quiet(sw.check_offline)
        self.assertEqual(code, 1)
        self.assertIn("c.yaml: single-source Application carries no", err)


class WaveTables(unittest.TestCase):
    """The README's and the overview's tables against the catalog's Applications."""

    APPS = [("a", 1), ("b", 2), ("c", 2), ("d", 3)]

    def doc(self, table: str, heading: str = sw.WAVE_TABLE_HEADING) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = pathlib.Path(tmp.name) / "README.md"
        path.write_text(f"# Title\n\n{heading}\n\nProse.\n\n{table}\nAfter.\n")
        return path

    TABLE = (
        "| Wave | Components | Why |\n"
        "|------|------------|-----|\n"
        "| 1 | `a`, then landing-zone's root | first |\n"
        "| 2-3 | `b` (2), `c` (2) and `d` (3); `docs/x.md` | then |\n"
    )

    def test_a_table_naming_every_application_at_its_wave(self):
        self.assertEqual(sw.wave_table_problems(self.doc(self.TABLE), self.APPS), [])

    def test_the_table_is_read_where_it_stands(self):
        # The first table under the first such heading, outside fenced blocks.
        heading = sw.WAVE_TABLE_HEADING
        text = (
            f"```\n{heading}\n| Wave | Components |\n| 9 | `x` |\n```\n\n"
            "## Elsewhere\n\n| Wave | Components |\n| 8 | `y` |\n\n"
            f"{heading}\n\n{self.TABLE}{heading}\n| Wave | Components |\n| 7 | `z` |\n"
        )
        header, rows = sw.wave_table(text) or ([], [])
        self.assertEqual(header, ["wave", "components", "why"])
        self.assertEqual([row[0] for row in rows], ["1", "2-3"])
        self.assertIsNone(sw.wave_table(f"{heading}\n\nNo table.\n## Next\n"))
        self.assertIsNone(sw.wave_table("No heading at all.\n"))

    def test_the_table_ends_at_its_first_line_that_is_not_a_row(self):
        text = f"{sw.WAVE_TABLE_HEADING}\n\n{self.TABLE}\nProse after it.\n\n| 6 | `late` |\n"
        _, rows = sw.wave_table(text) or ([], [])
        self.assertEqual([row[0] for row in rows], ["1", "2-3"])

    def test_a_table_that_is_not_there(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        missing = pathlib.Path(tmp.name) / "README.md"
        self.assertIn("does not exist", sw.wave_table_problems(missing, self.APPS)[0])
        for doc in (
            self.doc(self.TABLE, heading="## Other"),
            self.doc("| Wave | Why |\n| 1 | x |\n"),
        ):
            with self.subTest(doc=doc.read_text()):
                problems = sw.wave_table_problems(doc, self.APPS)
                self.assertEqual(len(problems), 1)
                self.assertIn("no table with Wave and Components columns", problems[0])

    def test_rows_that_cannot_be_read(self):
        table = self.TABLE + "| 4 | `e` |\n| four | `f` | x |\n| 5 | prose only | x |\n"
        problems = sw.wave_table_problems(self.doc(table), self.APPS)
        self.assertEqual(
            problems,
            [
                "README.md: '4 | `e`' is not a row of 3 columns",
                "README.md: 'four' is neither a wave nor a band of waves",
                "README.md: the row for 5 names no Application",
            ],
        )

    def test_a_name_in_a_band_states_its_own_wave(self):
        table = self.TABLE.replace("`b` (2)", "`b`").replace("`d` (3)", "`d` (4)")
        problems = sw.wave_table_problems(self.doc(table), self.APPS)
        self.assertEqual(
            problems,
            [
                "README.md: `b` sits in the row for 2-3 without the wave it syncs at",
                "README.md: `d` (4) sits in the row for 2-3",
                "README.md leaves out `b`, which syncs at 2",
                "README.md leaves out `d`, which syncs at 3",
            ],
        )

    def test_a_row_runs_from_its_first_wave_to_its_last(self):
        for stated, held in (("1-3", "2 to 3"), ("2-5", "2 to 3"), ("0-9", "2 to 3")):
            with self.subTest(stated=stated):
                table = self.TABLE.replace("| 2-3 |", f"| {stated} |")
                self.assertEqual(
                    sw.wave_table_problems(self.doc(table), self.APPS),
                    [f"README.md: the row for {stated} holds Applications at {held} alone"],
                )
        # One wave, written as a range, is what its Applications span too.
        alone = self.TABLE.replace(
            "| 2-3 | `b` (2), `c` (2) and `d` (3)", "| 2-3 | `b` (2), `c` (2)"
        )
        self.assertEqual(
            sw.wave_table_problems(self.doc(alone), self.APPS[:3]),
            ["README.md: the row for 2-3 holds Applications at 2 alone"],
        )

    def test_the_table_and_the_catalog_both_ways(self):
        apps = [*self.APPS, ("d", 4), ("e", 5)]
        table = self.TABLE.replace("`c` (2)", "`c` (3)") + "| 9 | `gone` | x |\n"
        problems = sw.wave_table_problems(self.doc(table), apps)
        self.assertEqual(
            problems,
            [
                "README.md puts `c` at 3, where the catalog syncs it at 2",
                "README.md puts `d` at 3, where the catalog syncs it at 3 and 4",
                "README.md leaves out `e`, which syncs at 5",
                "README.md names `gone`, which no ApplicationSet generates",
            ],
        )

    def test_a_table_inside_the_repository_is_named_by_its_path(self):
        self.assertEqual(sw._shown(sw.OVERVIEW), "docs/architecture/overview.md")
        self.assertEqual(sw._shown(pathlib.Path("/elsewhere/README.md")), "README.md")

    def test_both_tables_hold_the_catalog(self):
        cat = sw.read_catalog(sw.APPSET_DIR)
        self.assertGreater(len(cat.applications), 50)
        for doc in sw.WAVE_TABLES:
            with self.subTest(doc=doc.name):
                self.assertEqual(sw.wave_table_problems(doc, cat.applications), [])


class BandStatements(unittest.TestCase):
    """The documents that restate the bands, held to BANDS and EXCEPTIONS.

    The cases write each document's syntax over bands of their own, so moving a
    band takes an edit to BANDS and to the documents that restate it, and none
    here."""

    BANDS = {
        "base": (-1, 2),
        "net": (3, 3),
        "gateway-crds": (6, 6),
        "late": (5, 9),
        "end": (20, 20),
    }
    EXCEPTIONS = {("late", "nodes", 3)}
    # What each document in BAND_STATEMENTS says when it states those.
    TEXTS = (
        "Applications are created in order: base (-1 to 2) → net (3) / nodes (3) → late (5-9) "
        "/ gateway-api CRDs (6) → end (20).\n\nProse.\n",
        "### 7. Sync Wave Ordering\nThe ranges:\n- net: 3\n- base: -1 to 2 (first)\n"
        "- nodes: 3 (catalogued\n  under late)\n- late: 5-9\n- gateway-crds: 6\n- end: 20\n\nFlag.\n",
        "5. **Sync wave**: the wave number (base: -1 to 2, net: 3, nodes: 3, gateway-crds: 6, "
        "late: 5-9, end: 20). Prose (more).\n",
        "## Sync Wave Ordering\n\nProse.\n\n```mermaid\ngraph LR\n"
        "    A[Wave -1 to 2: Base] --> B[Wave 3: Net / 3: Nodes]\n"
        "    B --> C[Wave 5-9: Late / 6: Gateway API CRDs]\n    C --> D[Wave 20: End]\n```\n",
    )

    def setUp(self):
        patched = mock.patch.multiple(sw, BANDS=self.BANDS, EXCEPTIONS=self.EXCEPTIONS)
        patched.start()
        self.addCleanup(patched.stop)

    def problems(self, at: int, *edits: tuple[str, str]) -> list[str]:
        """What the gate says of the `at`th document's text, with `edits` made."""
        text = self.TEXTS[at]
        for old, new in edits:
            self.assertEqual(text.count(old), 1, old)
            text = text.replace(old, new)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        doc = pathlib.Path(tmp.name) / "DOC.md"
        doc.write_text(text, encoding="utf-8")
        return sw.band_statement_problems(sw.BAND_STATEMENTS[at]._replace(doc=doc))

    def test_each_syntax_states_the_bands(self):
        self.assertEqual(len(sw.BAND_STATEMENTS), len(self.TEXTS))
        for at in range(len(self.TEXTS)):
            with self.subTest(doc=sw.BAND_STATEMENTS[at].doc.name):
                self.assertEqual(self.problems(at), [])

    def test_each_statement_is_read_in_its_own_syntax(self):
        cases = [
            (0, "late (5-9)", "late (5-8)", "late 5 to 8, where BANDS gives 5 to 9"),
            (1, "- base: -1 to 2", "- base: 0-2", "base 0 to 2, where BANDS gives -1 to 2"),
            (2, "nodes: 3", "nodes: 4", "nodes 4, where EXCEPTIONS gives 3"),
            (3, "/ 6: Gateway", "/ 7: Gateway", "gateway-crds 7, where BANDS gives 6"),
        ]
        for at, old, new, stated in cases:
            with self.subTest(doc=sw.BAND_STATEMENTS[at].doc.name):
                self.assertEqual(self.problems(at, (old, new)), [f"DOC.md gives {stated}"])

    def test_a_statement_wrapped_onto_another_line(self):
        for at, old, new in (
            (0, "→ late", "→\nlate"),
            (0, "gateway-api CRDs (6)", "gateway-api\nCRDs\n(6)"),
            (0, "order: base", "order:\nbase"),
            (1, "- end: 20\n", "- end: 20\n  (the\n  last)\n"),
            (2, "nodes: 3, ", "nodes: 3,\n   "),
        ):
            with self.subTest(old=old):
                self.assertEqual(self.problems(at, (old, new)), [])

    def test_a_band_named_twice_or_named_for_no_category(self):
        self.assertEqual(
            self.problems(0, (" → end (20)", " → end (20) / net (3) / gpu (6)")),
            [
                "DOC.md states net twice",
                "DOC.md states a band for 'gpu', which is neither a category in BANDS nor a "
                "documented exception",
            ],
        )

    def test_a_band_left_out(self):
        self.assertEqual(self.problems(0, (" / nodes (3)", "")), ["DOC.md leaves out nodes (3)"])

    def test_an_entry_that_is_not_a_band(self):
        self.assertEqual(
            self.problems(2, ("end: 20", "end: last")),
            [
                "DOC.md: 'end: last' in the list in its sync-wave step is not a band",
                "DOC.md leaves out end (20)",
            ],
        )

    def test_a_wave_written_where_nothing_reads_it(self):
        # In a note beside a band, before the band's own, or in a node of
        # another shape: each states a wave, so each is read or refused.
        for at, old, new, problem in (
            (0, "late (5-9)", "late (30) (5-9)", "'late (30) (5-9)'"),
            (1, "(first)", "(first, wave 7)", "'- base: -1 to 2 (first, wave 7)'"),
            (3, "D[Wave 20: End]", "D[Wave 20: End] --> E(Wave 30: Gpu)", "a band for 'Gpu'"),
            (3, "D[Wave 20: End]", 'D[Wave 20: End] --> E{"Wave 30: Gpu"}', "a band for 'Gpu'"),
        ):
            with self.subTest(new=new):
                self.assertIn(problem, "\n".join(self.problems(at, (old, new))))

    def test_an_order_with_a_band_after_one_created_later(self):
        self.assertEqual(
            self.problems(0, ("base (-1 to 2) → net (3)", "net (3) → base (-1 to 2)")),
            ["DOC.md puts base (-1 to 2) after net (3), which is created later"],
        )
        self.assertEqual(
            self.problems(
                3, ("Wave -1 to 2: Base", "Wave 20: End"), ("20: End]\n", "-1 to 2: Base]\n")
            ),
            [
                "DOC.md puts net (3) after end (20), which is created later",
                "DOC.md puts nodes (3) after end (20), which is created later",
                "DOC.md puts late (5 to 9) after end (20), which is created later",
                "DOC.md puts gateway-crds (6) after end (20), which is created later",
                "DOC.md puts base (-1 to 2) after end (20), which is created later",
            ],
        )
        # Two bands that share a wave stand in either order, and a checklist
        # gives its bands in none.
        shared = (("late (5-9)", "gateway-crds (6)"), ("gateway-api CRDs (6)", "late (5-9)"))
        self.assertEqual(self.problems(0, *shared), [])
        self.assertTrue(self.TEXTS[1].index("- net") < self.TEXTS[1].index("- base"))

    def test_arrows_that_run_another_way_than_the_nodes_are_written(self):
        for new, problems in (
            (
                "D[Wave 20: End] --> C",
                [
                    "DOC.md draws D --> C, and C is not the node written after D",
                    "DOC.md draws no arrow from C to D, the node written after it",
                ],
            ),
            (
                "B --> D[Wave 20: End]",
                [
                    "DOC.md draws B --> D, and D is not the node written after B",
                    "DOC.md draws no arrow from C to D, the node written after it",
                ],
            ),
            (
                "C --> D[Wave 20: End]\n    D --> A",
                ["DOC.md draws D --> A, and A is not the node written after D"],
            ),
        ):
            with self.subTest(new=new):
                self.assertEqual(self.problems(3, ("C --> D[Wave 20: End]", new)), problems)

    def test_arrows_in_a_shape_nothing_reads(self):
        for new in ("C -.-> D[Wave 20: End]", "B[Wave 3: Net] & C --> D[Wave 20: End]"):
            with self.subTest(new=new):
                self.assertEqual(
                    self.problems(3, ("C --> D[Wave 20: End]", new))[0],
                    f"DOC.md: '{new}' is not nodes joined by arrows",
                )

    def test_several_nodes_at_one_end_of_an_arrow(self):
        # `&` draws both bands after net at once, whatever waves they give.
        line = "B --> C[Wave 5-9: Late / 6: Gateway API CRDs] & D[Wave 20: End]"
        text = ("CRDs]\n    C --> D[Wave 20: End]", "CRDs] & D[Wave 20: End]")
        self.assertEqual(
            self.problems(3, text), [f"DOC.md: '{line}' is not nodes joined by arrows"]
        )

    def test_a_node_that_gives_no_wave(self):
        for node in ("E", "E[60: Boards]"):
            with self.subTest(node=node):
                self.assertEqual(
                    self.problems(3, ("20: End]", f"20: End]\n    D --> {node}")),
                    ["DOC.md draws E, which gives no wave"],
                )

    def test_a_node_quoted_or_given_its_text_after_its_id(self):
        for old, new in (
            ("D[Wave 20: End]", 'D["Wave 20: End (last & only)"]'),
            ("D[Wave 20: End]", "D((Wave 20: End))"),
            ("C --> D[Wave 20: End]", "C --> D\n    D[Wave 20: End]"),
        ):
            with self.subTest(new=new):
                self.assertEqual(self.problems(3, (old, new)), [])

    def test_arrows_chained_on_one_line_and_comments_beside_them(self):
        for old, new in (
            ("Gateway API CRDs]\n    C --> D", "Gateway API CRDs] --> D"),
            ("graph LR\n", "flowchart LR\n\n    %% D --> A, Wave 7: Old\n"),
        ):
            with self.subTest(new=new):
                self.assertEqual(self.problems(3, (old, new)), [])

    def test_a_statement_that_is_gone_asserts_nothing_and_fails(self):
        self.assertEqual(
            self.problems(0, ("Applications are created in order: ", "Created: ")),
            [
                "DOC.md no longer holds the creation order in its Sync Waves section, or writes "
                "it in a shape this check does not read, so this check asserts nothing about it"
            ],
        )
        missing = sw.BAND_STATEMENTS[0]._replace(doc=pathlib.Path("/nowhere/GONE.md"))
        self.assertEqual(
            sw.band_statement_problems(missing),
            ["GONE.md does not exist, so its bands cannot be checked"],
        )

    def test_names_read_as_the_documents_write_them(self):
        for name, key in (
            ("Argo Workflows CRDs", "workflow-crds"),
            ("argo-workflows-crds", "workflow-crds"),
            ("gateway-api CRDs", "gateway-crds"),
            ("apps (dashboards)", "apps"),
            ("AI Platform", "ai-platform"),
            (" Bootstrap ", "bootstrap"),
        ):
            with self.subTest(name=name):
                self.assertEqual(sw.band_key(name), key)


class BandStatementsInTheTree(unittest.TestCase):
    """The four documents that ship, and a run that finds one of them wrong."""

    def test_every_statement_in_the_tree_holds_the_bands(self):
        self.assertEqual(
            [sw._shown(statement.doc) for statement in sw.BAND_STATEMENTS],
            [
                "CLAUDE.md",
                ".claude/agents/validator.md",
                ".claude/commands/add-addon.md",
                "docs/architecture/overview.md",
            ],
        )
        for statement in sw.BAND_STATEMENTS:
            with self.subTest(doc=statement.doc.name):
                self.assertEqual(sw.band_statement_problems(statement), [])

    def test_any_drifted_statement_fails_the_run(self):
        # Each in turn, with the other three as they ship, so a run that read
        # fewer than all of them would pass one of the four.
        for at, statement in enumerate(sw.BAND_STATEMENTS):
            text = statement.doc.read_text(encoding="utf-8")
            found = statement.region.search(text)
            assert found is not None
            *_, last = re.finditer(r"\d+", found.group(1))
            lo, hi = (found.start(1) + end for end in last.span())
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            doc = pathlib.Path(tmp.name) / statement.doc.name
            doc.write_text(f"{text[:lo]}{int(last[0]) + 1}{text[hi:]}", encoding="utf-8")
            drifted = list(sw.BAND_STATEMENTS)
            drifted[at] = statement._replace(doc=doc)
            with (
                self.subTest(doc=statement.doc.name),
                mock.patch.object(sw, "BAND_STATEMENTS", tuple(drifted)),
            ):
                code, out, err = quiet(sw.check_offline)
                self.assertEqual(code, 1)
                self.assertIn(f"CONFLICT  {doc.name}: {statement.what}", out)
                self.assertRegex(err, rf"{doc.name} gives \S+ .*, where BANDS gives ")


class ManifestKinds(unittest.TestCase):
    def test_kinds_and_the_crds_a_stream_defines(self):
        text = """
apiVersion: v1
kind: ConfigMap
data: {a: =}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
spec: {group: g.io, names: {kind: Thing}}
---
- not an object
---
apiVersion: g.io/v1
kind: Thing
---
{}
"""
        kinds, crds = sw.manifest_kinds(sw.manifest_objects(text))
        self.assertEqual(
            kinds,
            {
                ("", "ConfigMap"),
                ("apiextensions.k8s.io", "CustomResourceDefinition"),
                ("g.io", "Thing"),
            },
        )
        self.assertEqual(crds, {("g.io", "Thing")})

    def test_plurals(self):
        self.assertIn("workflowtemplates", sw.plurals("WorkflowTemplate"))
        self.assertIn("policies", sw.plurals("Policy"))
        self.assertIn("ingresses", sw.plurals("Ingress"))


class PriorityClassesInARender(unittest.TestCase):
    """The classes a render creates, and the ones its pods name."""

    STREAM = """
apiVersion: scheduling.k8s.io/v1
kind: PriorityClass
metadata: {name: platform-critical}
value: 1000000
---
apiVersion: example.io/v1
kind: PriorityClass
metadata: {name: not-a-scheduling-class}
---
apiVersion: apps/v1
kind: Deployment
spec:
  template:
    spec:
      priorityClassName: platform-critical
      containers: [{name: a}]
---
apiVersion: batch/v1
kind: CronJob
spec:
  jobTemplate:
    spec:
      template:
        spec: {priorityClassName: from-a-cronjob, containers: [{name: b}]}
---
apiVersion: argoproj.io/v1alpha1
kind: Rollout
spec:
  template:
    spec: {priorityClassName: from-a-custom-resource, containers: [{name: c}]}
---
apiVersion: v1
kind: List
items:
  - {priorityClassName: in-a-list, containers: []}
  - {priorityClassName: "", containers: [{name: unnamed}]}
  - {priorityClassName: 7, containers: [{name: not-a-name}]}
  - {containers: [{name: none-named}]}
---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
spec:
  versions:
    - schema:
        openAPIV3Schema:
          properties:
            priorityClassName: {type: string}
            containers: {type: array}
"""

    def test_a_pod_spec_is_any_mapping_with_a_list_of_containers(self):
        objects = sw.manifest_objects(self.STREAM)
        names = [str(spec.get("priorityClassName")) for spec in sw.pod_specs(objects)]
        self.assertEqual(
            names,
            [
                "platform-critical",
                "from-a-cronjob",
                "from-a-custom-resource",
                "in-a-list",
                "",
                "7",
                "None",
            ],
        )
        self.assertEqual(list(sw.pod_specs("containers")), [])

    def test_the_classes_created_and_the_classes_named(self):
        created, named = sw.priority_classes(sw.manifest_objects(self.STREAM))
        self.assertEqual(created, {"platform-critical"})
        self.assertEqual(
            named,
            {"platform-critical", "from-a-cronjob", "from-a-custom-resource", "in-a-list"},
        )

    def test_the_group_an_api_version_names(self):
        self.assertEqual(sw.api_group({"apiVersion": "scheduling.k8s.io/v1"}), "scheduling.k8s.io")
        self.assertEqual(sw.api_group({"apiVersion": "v1"}), "")
        self.assertEqual(sw.api_group({}), "")


class FleetClassUses(unittest.TestCase):
    CLASSES = (
        "apiVersion: scheduling.k8s.io/v1\nkind: PriorityClass\nmetadata: {name: critical}\n"
        "---\napiVersion: scheduling.k8s.io/v1\nkind: PriorityClass\nmetadata: {name: standard}\n"
    )

    @staticmethod
    def pod(name: str) -> str:
        return f"apiVersion: v1\nkind: Pod\nspec: {{priorityClassName: {name}, containers: []}}\n"

    def test_each_class_with_who_creates_it_and_who_names_it(self):
        fleet = sw.Fleet()
        fleet.add(("classes.yaml", "addons/bootstrap/priority-classes"), self.CLASSES)
        fleet.add(("again.yaml", "elsewhere"), self.CLASSES.split("---")[0])
        fleet.add(("boot.yaml", "addons/bootstrap/cert-manager"), self.pod("critical"))
        fleet.add(("obs.yaml", "addons/observability/loki"), self.pod("standard"))
        fleet.add(("ops.yaml", "addons/operations/karpenter"), self.pod("system-cluster-critical"))
        fleet.add(("ops.yaml", "addons/operations/typo"), self.pod("platfrom-standard"))
        fleet.add(("obs.yaml", "addons/observability/typo"), self.pod("platfrom-standard"))
        uses, missing = fleet.class_uses()
        self.assertEqual(
            uses,
            {
                ("critical", "classes.yaml", "boot.yaml"),
                ("critical", "again.yaml", "boot.yaml"),
                ("standard", "classes.yaml", "obs.yaml"),
            },
        )
        self.assertEqual(
            missing,
            {
                "platfrom-standard": {
                    ("ops.yaml", "addons/operations/typo"),
                    ("obs.yaml", "addons/observability/typo"),
                }
            },
        )


class PriorityClassProblems(unittest.TestCase):
    WAVES = {"classes.yaml": -1, "late.yaml": 5, "boot.yaml": 0, "security.yaml": 10}

    def test_a_class_created_ahead_of_every_pod_naming_it(self):
        uses = {
            ("critical", "classes.yaml", "boot.yaml"),
            ("critical", "classes.yaml", "security.yaml"),
        }
        problems, lines = sw.priority_class_problems(uses, {}, self.WAVES)
        self.assertEqual(problems, [])
        self.assertEqual(
            lines,
            [
                f"  ok          {'critical':24} classes.yaml @-1 -> boot.yaml @0",
                f"  ok          {'critical':24} classes.yaml @-1 -> security.yaml @10",
            ],
        )

    def test_a_class_created_with_or_after_a_pod_naming_it(self):
        uses = {
            ("critical", "late.yaml", "boot.yaml"),
            ("critical", "boot.yaml", "boot.yaml"),
        }
        problems, lines = sw.priority_class_problems(uses, {}, self.WAVES)
        self.assertEqual(len(problems), 1)
        self.assertIn(
            "boot.yaml (wave 0) renders pods naming PriorityClass critical but is not created "
            "after boot.yaml (wave 0), which creates it",
            problems[0],
        )
        self.assertIn("refuses those pods until the class exists", problems[0])
        self.assertEqual(lines, [f"  CONFLICT    {'critical':24} boot.yaml @0 -> boot.yaml @0"])

    def test_the_earliest_of_several_creators_is_the_one_a_pod_waits_for(self):
        uses = {
            ("critical", "late.yaml", "security.yaml"),
            ("critical", "classes.yaml", "security.yaml"),
        }
        problems, lines = sw.priority_class_problems(uses, {}, self.WAVES)
        self.assertEqual(problems, [])
        self.assertEqual(
            lines, [f"  ok          {'critical':24} classes.yaml @-1 -> security.yaml @10"]
        )

    def test_a_wave_that_cannot_be_read(self):
        uses = {("critical", "classes.yaml", "unannotated.yaml")}
        problems, lines = sw.priority_class_problems(uses, {}, self.WAVES)
        self.assertEqual(
            problems,
            [
                "PriorityClass critical: unannotated.yaml is not an ApplicationSet with a "
                "sync-wave annotation, so when its Applications are created cannot be read"
            ],
        )
        self.assertEqual(lines, [f"  UNREAD      {'critical':24} classes.yaml -> unannotated.yaml"])

    def test_a_class_nothing_creates(self):
        missing = {"typo": {("b.yaml", "addons/b"), ("a.yaml", "addons/a")}}
        problems, lines = sw.priority_class_problems(set(), missing, self.WAVES)
        self.assertEqual(
            problems,
            [
                "a.yaml (addons/a), b.yaml (addons/b) renders pods naming PriorityClass typo, "
                "which neither an Application nor the API server creates: the API server "
                "refuses every one of those pods"
            ],
        )
        self.assertEqual(lines, [f"  MISSING     {'typo':24} <- a.yaml, b.yaml"])

    def test_the_classes_the_api_server_creates(self):
        self.assertEqual(
            sw.SYSTEM_PRIORITY_CLASSES, {"system-node-critical", "system-cluster-critical"}
        )


class FleetEdges(unittest.TestCase):
    CRD = (
        "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n"
        "spec: {group: g.io, names: {kind: G}}\n"
    )
    CR = "apiVersion: g.io/v1\nkind: G\n"
    OTHERS = "apiVersion: h.io/v1\nkind: H\n---\napiVersion: w.io/v1\nkind: Workflow\n"

    def test_every_way_a_crd_is_installed(self):
        fleet = sw.Fleet()
        fleet.add(("p.yaml", "addons/a/p"), self.CRD + "---\n" + self.CR)  # its own CR: no edge
        fleet.add(("c.yaml", "addons/a/c"), self.CR)
        fleet.add(("c.yaml", "addons/a/c2"), self.OTHERS)
        fleet.add(("same.yaml", "one"), self.CRD)
        fleet.add(("same.yaml", "two"), self.CR)
        fleet.group_owners["h.io"] = {("h.yaml", "dir")}
        fleet.named_owners[("w.io", "workflows")] = {("w.yaml", "dir")}
        self.assertEqual(
            fleet.edges(),
            {
                ("g.io", "p.yaml", "c.yaml"),
                ("g.io", "same.yaml", "c.yaml"),
                ("g.io", "p.yaml", "same.yaml"),
                ("g.io", "same.yaml", "same.yaml"),
                ("g.io", "same.yaml", "p.yaml"),
                ("h.io", "h.yaml", "c.yaml"),
                ("w.io", "w.yaml", "c.yaml"),
            },
        )

    def test_the_record_a_render_can_show(self):
        edges = [sw.CrdEdge("g.io", "p.yaml", {"c.yaml": "e", "portal-tenants.yaml": "e"})]
        self.assertEqual(sw.recorded_edges(edges), {("g.io", "p.yaml", "c.yaml")})

    def test_drift_both_ways(self):
        problems = sw.edge_drift({("g.io", "p.yaml", "c.yaml")}, {("h.io", "p.yaml", "d.yaml")})
        self.assertEqual(len(problems), 2)
        self.assertIn("c.yaml renders g.io objects, whose CRDs p.yaml installs", problems[0])
        self.assertIn("no render shows it", problems[1])


class KindsNothingServes(unittest.TestCase):
    """A rendered kind that is neither built in nor installed by an Application."""

    BUILTIN = frozenset(
        {
            ("", "ConfigMap"),
            ("apps", "Deployment"),
            ("apiextensions.k8s.io", "CustomResourceDefinition"),
        }
    )

    def test_only_kinds_with_no_server_are_named(self):
        fleet = sw.Fleet()
        fleet.add(("p.yaml", "addons/a/p"), FleetEdges.CRD)
        fleet.add(
            ("c.yaml", "addons/a/c"),
            "apiVersion: v1\nkind: ConfigMap\n---\n"
            + FleetEdges.CR
            + "---\n"
            + FleetEdges.OTHERS
            + "---\napiVersion: x.io/v1\nkind: X\n",
        )
        fleet.add(("d.yaml", "addons/a/d"), "apiVersion: x.io/v1\nkind: X\n")
        fleet.add(("e.yaml", "addons/a/e"), "apiVersion: apps/v1\nkind: Deploymnet\n")
        fleet.group_owners["h.io"] = {("h.yaml", "dir")}
        fleet.named_owners[("w.io", "workflows")] = {("w.yaml", "dir")}
        self.assertEqual(
            fleet.unserved(self.BUILTIN),
            {
                ("x.io", "X"): {("c.yaml", "addons/a/c"), ("d.yaml", "addons/a/d")},
                ("apps", "Deploymnet"): {("e.yaml", "addons/a/e")},
            },
        )

    def test_a_custom_group_and_a_builtin_one_are_told_apart(self):
        problems = sw.unserved_problems(
            {
                ("x.io", "X"): {("d.yaml", "addons/a/d"), ("c.yaml", "addons/a/c")},
                ("apps", "Deploymnet"): {("e.yaml", "addons/a/e")},
                ("", "Secrett"): {("f.yaml", "addons/a/f")},
            },
            self.BUILTIN,
        )
        self.assertEqual(len(problems), 3)
        self.assertIn("f.yaml (addons/a/f) renders Secrett in the built-in core group", problems[0])
        self.assertIn(
            "e.yaml (addons/a/e) renders Deploymnet in the built-in apps group", problems[1]
        )
        self.assertIn("correct the manifest's kind or apiVersion", problems[1])
        self.assertIn(
            "c.yaml (addons/a/c), d.yaml (addons/a/d) renders X (x.io), which the API server "
            "serves only once a CRD defines it",
            problems[2],
        )
        self.assertIn("record the edge in CRD_PRECEDENCE", problems[2])


class BuiltinKinds(unittest.TestCase):
    """What scripts/builtinkinds answers, and every way the gate refuses it."""

    ANSWER = json.dumps(
        {
            "library": "v0.37.3",
            "kinds": [{"group": "", "kind": "ConfigMap"}, {"group": "apps", "kind": "Deployment"}],
        }
    )

    def ask(self, *results: subprocess.CompletedProcess) -> tuple[Any, mock.MagicMock]:
        with mock.patch.object(sw.gatelib, "run", side_effect=list(results)) as run:
            return quiet(sw.builtin_kinds), run

    def test_the_program_is_built_and_asked(self):
        (answer, _, _), run = self.ask(
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, self.ANSWER, ""),
        )
        self.assertEqual(
            answer, ("v0.37.3", frozenset({("", "ConfigMap"), ("apps", "Deployment")}))
        )
        build, call = run.call_args_list
        self.assertEqual(build.args[0][:2], ["go", "build"])
        self.assertEqual(build.kwargs["cwd"], sw.BUILTIN_PROGRAM_DIR)
        self.assertEqual(call.args[0], [build.args[0][3]])

    def test_a_program_that_does_not_build_or_answer(self):
        for results, said in (
            ((subprocess.CompletedProcess([], 1, "", "undefined: scheme\n"),), "does not build"),
            (
                (
                    subprocess.CompletedProcess([], 0, "", ""),
                    subprocess.CompletedProcess([], 2, "", "usage\n"),
                ),
                "builtinkinds exited 2",
            ),
        ):
            with self.subTest(said=said):
                out = io.StringIO()
                with (
                    mock.patch.object(sw.gatelib, "run", side_effect=list(results)),
                    contextlib.redirect_stdout(out),
                    self.assertRaises(SystemExit) as raised,
                ):
                    sw.builtin_kinds()
                self.assertEqual(raised.exception.code, sw.gatelib.CANNOT_RUN)
                self.assertIn(said, out.getvalue())

    def test_answers_that_name_no_kind(self):
        for stdout, said in (
            ("kinds:", "no JSON"),
            ("[]", "list, not an object"),
            ("{}", "named no kind"),
            ('{"kinds": []}', "named no kind"),
            ('{"kinds": ["Pod"]}', "'Pod', which names no kind"),
            ('{"kinds": [{"group": "apps", "kind": ""}]}', "which names no kind"),
            ('{"kinds": [{"kind": "Pod"}]}', "which names no kind"),
        ):
            with self.subTest(stdout=stdout):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as raised:
                    sw.read_builtin(stdout)
                self.assertEqual(raised.exception.code, sw.gatelib.CANNOT_RUN)
                self.assertIn(said, out.getvalue())

    def test_an_answer_naming_no_library(self):
        library, kinds = sw.read_builtin('{"kinds": [{"group": "", "kind": "Pod"}]}')
        self.assertEqual((library, kinds), ("unknown", frozenset({("", "Pod")})))


class RenderSource(unittest.TestCase):
    """One ApplicationSet source, as `--rendered` reads it."""

    dms = sw._load("check_directory_manifest_size", "check-directory-manifest-size.py")
    CATALOG = '{{ index .metadata.annotations "gitops/repo-url" }}'
    PER_ENV = '{{ index .metadata.labels "environment" }}'

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        patcher = mock.patch.object(sw, "REPO_ROOT", self.root)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.fleet = sw.Fleet()

    def read(self, src: dict, appset: str = "a.yaml") -> list[str]:
        return sw._render_source(
            self.fleet, self.dms, appset, {}, src, ["development"], {"owner.yaml"}
        )

    def test_sources_with_no_path(self):
        self.assertEqual(self.read({"chart": "c", "repoURL": "https://charts"}), [])
        self.assertEqual(self.read({"ref": "values"}), [])

    def test_a_helm_chart_read_from_a_path(self):
        problems = self.read({"path": "charts/x", "helm": {"valueFiles": []}})
        self.assertIn("reads a Helm chart from a path", problems[0])

    def test_remote_sources(self):
        remote = {"repoURL": "https://github.com/o/r", "targetRevision": "v1", "path": "crds"}
        self.assertEqual(self.read(remote, appset="owner.yaml"), [])
        self.assertEqual(self.read(remote, appset="portal-tenants.yaml"), [])
        self.assertIn("which nothing here renders", self.read(remote)[0])

    def test_an_in_tree_kustomization(self):
        overlay = self.root / "addons" / "a" / "k" / "overlays" / "development"
        overlay.mkdir(parents=True)
        (overlay / "kustomization.yaml").write_text("resources: []\n")
        src = {"repoURL": self.CATALOG, "path": f"addons/a/k/overlays/{self.PER_ENV}"}
        built = subprocess.CompletedProcess([], 0, "apiVersion: g.io/v1\nkind: G\n", "")
        with mock.patch.object(sw.gatelib, "run", return_value=built) as run:
            self.assertEqual(self.read(src), [])
        self.assertEqual(run.call_args.args[0][:3], ["kustomize", "build", "--enable-helm"])
        self.assertEqual(self.fleet.renders[("a.yaml", "addons/a/k")], {("g.io", "G")})

        broken = subprocess.CompletedProcess([], 1, "", "no such resource\n")
        with mock.patch.object(sw.gatelib, "run", return_value=broken):
            self.assertIn("kustomize could not build", self.read(src)[0])

    def test_an_in_tree_directory(self):
        top = self.root / "manifests"
        (top / "deeper").mkdir(parents=True)
        (top / "one.yaml").write_text("apiVersion: g.io/v1\nkind: G\n")
        (top / "notes.txt").write_text("not a manifest\n")
        (top / "deeper" / "two.yml").write_text("apiVersion: h.io/v1\nkind: H\n")
        flat = {"repoURL": self.CATALOG, "path": "manifests"}
        self.assertEqual(self.read(flat), [])
        self.assertEqual(self.fleet.renders[("a.yaml", "manifests")], {("g.io", "G")})
        self.assertEqual(self.read({**flat, "directory": {"recurse": True}}), [])
        self.assertEqual(
            self.fleet.renders[("a.yaml", "manifests")], {("g.io", "G"), ("h.io", "H")}
        )

    def test_paths_that_name_no_directory_here(self):
        self.assertEqual(self.read({"repoURL": self.CATALOG, "path": "nowhere"}), [])
        self.assertEqual(self.read({"repoURL": self.CATALOG, "path": "{{ .unknown }}"}), [])
        self.assertEqual(self.fleet.renders, {})


class RenderFleet(unittest.TestCase):
    """The whole derivation, against stand-ins for render-addons.py and the
    directory-size gate."""

    def fakes(self, template):
        unit = types.SimpleNamespace(chart="c", version="1", appset="u.yaml", path="addons/a/c")
        skipped = types.SimpleNamespace(
            chart="skipped", version="1", appset="s.yaml", path="addons/a/s"
        )
        owner = types.SimpleNamespace(
            appset="crds.yaml",
            source=("https://github.com/o/r", "v1", "crds"),
            crd_groups=("whole.io",),
            objects=("CustomResourceDefinition/workflows.w.io", "ValidatingAdmissionPolicy/x"),
        )
        ra = types.SimpleNamespace(
            discover=lambda: [unit, skipped],
            SKIP_CHARTS={"skipped": "reason"},
            ENVIRONMENTS=["development", "hub"],
            template=template,
            DIRECTORY_OWNERS=(owner,),
        )
        dms = types.SimpleNamespace(
            environments=lambda: ["development"], sources_of=lambda doc: [{"ref": "values"}]
        )
        return {"render_addons": ra, "check_directory_manifest_size": dms}

    def fleet(self, template):
        modules = self.fakes(template)
        runtime = sw.CrdEdge("cilium.io", "net.yaml", {}, registered_at_runtime="r")
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        appsets = pathlib.Path(tmp.name)
        (appsets / "a.yaml").write_text("kind: ApplicationSet\nspec: {}\n---\nkind: ConfigMap\n")
        with (
            mock.patch.object(sw, "_load", side_effect=lambda name, _file: modules[name]),
            mock.patch.object(sw, "APPSET_DIR", appsets),
        ):
            return sw.render_fleet([runtime, sw.CrdEdge("g.io", "p.yaml")])

    def test_every_kind_of_provider(self):
        def template(unit, env):
            if env == "hub":
                return True, "no env delta", ""
            return True, "rendered", "apiVersion: whole.io/v1\nkind: W\n"

        fleet, failures = self.fleet(template)
        self.assertEqual(failures, [])
        self.assertEqual(fleet.renders, {("u.yaml", "addons/a/c"): {("whole.io", "W")}})
        self.assertEqual(fleet.group_owners["whole.io"], {("crds.yaml", "crds")})
        self.assertEqual(fleet.group_owners["cilium.io"], {("net.yaml", "<runtime>")})
        self.assertNotIn("g.io", fleet.group_owners)
        self.assertEqual(fleet.named_owners, {("w.io", "workflows"): {("crds.yaml", "crds")}})
        self.assertEqual(fleet.edges(), {("whole.io", "crds.yaml", "u.yaml")})

    def test_a_unit_that_does_not_render(self):
        _, failures = self.fleet(lambda unit, env: (False, "bad values", ""))
        self.assertEqual(
            failures,
            [
                "c@1 (development) did not render: bad values",
                "c@1 (hub) did not render: bad values",
            ],
        )


class CheckRendered(unittest.TestCase):
    EDGES = {("policies.kyverno.io", "addons-security.yaml", "kyverno-policies.yaml")}
    BUILTIN = ("v0.37.3", frozenset({("", "ConfigMap")}))
    USES = {("platform-critical", "addons-bootstrap-kustomize.yaml", "addons-bootstrap.yaml")}
    WAVES = {"addons-bootstrap-kustomize.yaml": -1, "addons-bootstrap.yaml": 0}

    def run_with(self, fleet: Any, failures: list[str]) -> tuple[int, str, str]:
        with (
            mock.patch.object(sw, "builtin_kinds", return_value=self.BUILTIN),
            mock.patch.object(sw, "render_fleet", return_value=(fleet, failures)),
            mock.patch.object(
                sw, "read_catalog", return_value=sw.Catalog(appset_waves=dict(self.WAVES))
            ),
        ):
            return quiet(sw.check_rendered)

    @classmethod
    def fleet(
        cls,
        edges: set[tuple[str, str, str]],
        renders: bool = True,
        unserved: dict[tuple[str, str], set[tuple[str, str]]] | None = None,
        uses: set[tuple[str, str, str]] | None = None,
    ) -> Any:
        return types.SimpleNamespace(
            renders={("a", "b"): set()} if renders else {},
            edges=lambda: edges,
            unserved=lambda builtin: unserved or {},
            class_uses=lambda: (cls.USES if uses is None else uses, {}),
        )

    def test_a_program_that_cannot_answer_renders_nothing(self):
        def refuse():
            sys.exit(sw.gatelib.CANNOT_RUN)

        with (
            mock.patch.object(sw, "builtin_kinds", side_effect=refuse),
            mock.patch.object(sw, "render_fleet") as render,
            self.assertRaises(SystemExit) as raised,
        ):
            sw.check_rendered()
        self.assertEqual(raised.exception.code, sw.gatelib.CANNOT_RUN)
        render.assert_not_called()

    def test_a_fleet_that_did_not_render(self):
        code, out, _ = self.run_with(self.fleet(set()), ["c@1 (development) did not render: x"])
        self.assertEqual(code, sw.gatelib.CANNOT_RUN)
        self.assertIn("the fleet did not render", out)

    def test_a_derivation_that_read_nothing(self):
        for fleet in (self.fleet(set(), renders=False), self.fleet(set())):
            code, out, _ = self.run_with(fleet, [])
            self.assertEqual(code, sw.gatelib.CANNOT_RUN)
            self.assertIn("the derivation read nothing", out)

    def test_drift_fails(self):
        code, out, err = self.run_with(self.fleet(self.EDGES | {("g.io", "p.yaml", "c.yaml")}), [])
        self.assertEqual(code, 1)
        self.assertIn("UNRECORDED", out)
        self.assertIn("finding(s) in what the fleet renders", err)

    def test_a_derivation_that_named_no_class(self):
        code, out, _ = self.run_with(self.fleet(self.EDGES, uses=set()), [])
        self.assertEqual(code, sw.gatelib.CANNOT_RUN)
        self.assertIn("no pod in the 1 Application(s) rendered names a PriorityClass", out)

    def test_a_class_created_too_late_fails(self):
        late = {("platform-critical", "addons-bootstrap.yaml", "addons-bootstrap-kustomize.yaml")}
        recorded = sw.recorded_edges(sw.CRD_PRECEDENCE)
        code, out, err = self.run_with(self.fleet(recorded, uses=late), [])
        self.assertEqual(code, 1)
        self.assertIn("CONFLICT    platform-critical", out)
        self.assertIn("1 finding(s) in what the fleet renders", err)
        self.assertIn(
            "addons-bootstrap-kustomize.yaml (wave -1) renders pods naming PriorityClass "
            "platform-critical but is not created after addons-bootstrap.yaml (wave 0)",
            err,
        )

    def test_a_kind_nothing_serves_fails(self):
        recorded = sw.recorded_edges(sw.CRD_PRECEDENCE)
        unserved = {("x.io", "X"): {("c.yaml", "addons/a/c"), ("d.yaml", "addons/a/d")}}
        code, out, err = self.run_with(self.fleet(recorded, unserved=unserved), [])
        self.assertEqual(code, 1)
        self.assertIn("UNSERVED   X (x.io) <- c.yaml, d.yaml", out)
        self.assertIn("1 finding(s)", err)
        self.assertIn("serves only once a CRD defines it", err)

    def test_the_record_and_the_renders_agree(self):
        code, out, _ = self.run_with(self.fleet(sw.recorded_edges(sw.CRD_PRECEDENCE)), [])
        self.assertEqual(code, 0)
        self.assertIn("Every CRD edge the fleet renders is in CRD_PRECEDENCE", out)
        self.assertIn("every kind rendered is built in or installed by an Application", out)
        self.assertIn("1 kinds are built in (client-go v0.37.3)", out)
        self.assertIn("recorded   portal-tenants.yaml", out)
        self.assertNotIn("UNSERVED", out)
        self.assertIn(
            f"  ok          {'platform-critical':24} addons-bootstrap-kustomize.yaml @-1 -> "
            "addons-bootstrap.yaml @0",
            out,
        )
        self.assertIn("every PriorityClass a pod names is created before it", out)


class Main(unittest.TestCase):
    def test_each_half(self):
        with (
            mock.patch.object(sw, "check_offline", return_value=0) as offline,
            mock.patch.object(sw, "check_rendered", return_value=2) as rendered,
        ):
            self.assertEqual(sw.main([]), 0)
            self.assertEqual(sw.main(["--rendered"]), 2)
        offline.assert_called_once_with()
        rendered.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
