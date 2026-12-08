"""Unit tests for the Falco rule-floor gate.

The gate answers "is every rule set installed on a node one Falco actually
loads?". Its own failure mode is a FALSE NEGATIVE — reporting the fleet healthy
while a tier sits unread on disk — because that failure is silent in exactly the
way the gate exists to prevent. These concentrate on the decisions that produce
it: which paths count as read, and which priorities count as loading a rule.

Everything here is offline. The rule-set reader is exercised against a scripted
registry (scripts/tests/fakeregistry.py) through registry.py's client, the same
path a run against ghcr.io takes. TheGateRunWhole runs main() the same way end
to end: a fixture tree, a chart and rule sets served through that client, and the
real helm rendering the chart.
"""

import contextlib
import hashlib
import http.client
import io
import json
import pathlib
import shutil
import tarfile
import tempfile
import unittest
from unittest import mock

import fakeregistry as fake
import yaml
from gateloader import load

gate = load("check-falco-rule-floor")
registry = load("registry")

HAS_HELM = shutil.which("helm") is not None


class PathIsRead(unittest.TestCase):
    """falcoctl writes to the root of the shared dir; Falco reads a listed set.

    The gap between those two is the defect the gate exists for, so the rule
    deciding it is tested directly rather than through a whole run.
    """

    FILES = {"/etc/falco/falco_rules.yaml", "/etc/falco/falco_rules.local.yaml"}
    DIRS = {"/etc/falco/rules.d"}

    def test_a_named_file_is_read(self):
        self.assertTrue(gate.reachable("/etc/falco/falco_rules.yaml", self.FILES, self.DIRS))

    def test_a_file_under_a_named_directory_is_read(self):
        self.assertTrue(gate.reachable("/etc/falco/rules.d/extra.yaml", self.FILES, self.DIRS))

    def test_an_installed_but_unnamed_file_is_not_read(self):
        """The exact shape #231 shipped against: the tier downloads and sits."""
        self.assertFalse(
            gate.reachable("/etc/falco/falco-sandbox_rules.yaml", self.FILES, self.DIRS),
            "a rule set falcoctl installs but rules_files does not name was "
            "reported as read, which is the regression this gate exists to catch",
        )

    def test_a_sibling_sharing_a_directory_prefix_is_not_read(self):
        """Anchored on a separator: `rules.d` must not cover `rules.disabled`."""
        self.assertFalse(gate.reachable("/etc/falco/rules.disabled", self.FILES, self.DIRS))

    def test_the_directory_itself_is_not_a_rule_file(self):
        self.assertFalse(gate.reachable("/etc/falco/rules.d", self.FILES, self.DIRS))


class SeverityOrder(unittest.TestCase):
    """Falco loads a rule when its priority is at least as severe as the floor.

    Getting the direction wrong inverts the gate: it would pass the strict
    configuration it exists to reject and fail the permissive one.
    """

    def test_more_severe_than_the_floor_loads(self):
        self.assertLessEqual(gate.rank("critical"), gate.rank("warning"))

    def test_less_severe_than_the_floor_does_not(self):
        self.assertGreater(gate.rank("info"), gate.rank("warning"))

    def test_informational_is_the_long_spelling_of_info(self):
        self.assertEqual(gate.rank("informational"), gate.rank("info"))

    def test_case_and_padding_are_tolerated(self):
        self.assertEqual(gate.rank("  CRITICAL "), gate.rank("critical"))

    def test_an_unknown_spelling_is_rejected_not_ordered(self):
        """-1 must not sort as "most severe" and quietly load everything."""
        self.assertEqual(gate.rank("urgent"), -1)

    def test_the_minimum_is_permissive_enough_for_info_rules(self):
        """The privileged-container rules are INFO; `notice` leaves them unloaded."""
        self.assertGreaterEqual(gate.rank(gate.MIN_PRIORITY), gate.rank("info"))
        self.assertGreater(gate.rank(gate.MIN_PRIORITY), gate.rank("notice"))


class RulesFilesSplit(unittest.TestCase):
    """rules_files mixes files and directories, and they are matched differently."""

    def setUp(self):
        self._saved = list(gate.failures)
        self.addCleanup(lambda: gate.failures.__setitem__(slice(None), self._saved))
        gate.failures.clear()

    def test_files_and_directories_are_separated(self):
        files, dirs = gate.read_paths(
            {"rules_files": ["/etc/falco/a.yaml", "/etc/falco/b.yml", "/etc/falco/rules.d"]},
            "development",
        )
        self.assertEqual(files, {"/etc/falco/a.yaml", "/etc/falco/b.yml"})
        self.assertEqual(dirs, {"/etc/falco/rules.d"})
        self.assertEqual(gate.failures, [])

    def test_a_trailing_slash_does_not_make_a_second_directory(self):
        _, dirs = gate.read_paths({"rules_files": ["/etc/falco/rules.d/"]}, "staging")
        self.assertEqual(dirs, {"/etc/falco/rules.d"})

    def test_an_absent_rules_files_is_reported(self):
        files, dirs = gate.read_paths({}, "production")
        self.assertEqual((files, dirs), (set(), set()))
        self.assertTrue(
            any("rules_files" in f for f in gate.failures),
            f"an empty rules_files was accepted: {gate.failures}",
        )


class DerivedFromTheTree(unittest.TestCase):
    """Coordinates and environments come from the repo, never re-declared here."""

    def test_chart_pin_comes_from_the_applicationset(self):
        repo, chart, version = gate.chart_pin()
        self.assertEqual(chart, "falco")
        self.assertTrue(repo.startswith("http"), repo)
        self.assertRegex(version, r"^\d+\.\d+\.\d+$")

    def test_environments_are_read_from_the_addon_directory(self):
        envs = gate.environments()
        self.assertIn("production", envs)
        self.assertTrue(envs, "no environment discovered — the gate would check none")


def _rules_layer(files: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, text in files.items():
            data = text.encode()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class ReadingARuleSetThroughTheSharedClient(unittest.TestCase):
    """rulesfile() reads ghcr.io through the shared registry client, not a reader of its own.

    So the anonymous token comes from the challenge, a 429 waits as long as the
    registry asks, the layer is checked against its digest, and a read that
    fails is classified the way every other registry read is — each of which a
    second reader would have to get right separately.
    """

    REPO = "falcosecurity/rules/falco-rules"
    BASE = f"https://ghcr.io/v2/{REPO}"
    MANIFEST = f"{BASE}/manifests/4"
    CHALLENGE = (
        f'Bearer realm="https://ghcr.io/token",service="ghcr.io",scope="repository:{REPO}:pull"'
    )

    def setUp(self):
        gate.failures.clear()
        self.addCleanup(gate.failures.clear)
        self.layer = _rules_layer({"falco_rules.yaml": "- rule: one\n  priority: INFO\n"})
        self.digest = "sha256:" + hashlib.sha256(self.layer).hexdigest()
        self.config = gate.RULESFILE_CONFIG

    def registry(self, req):
        url = req.full_url
        if url.startswith("https://ghcr.io/token?"):
            return json.dumps({"token": "t"}).encode()
        if fake.auth(req) != "Bearer t":
            return fake.http_error(url, 401, {"WWW-Authenticate": self.CHALLENGE})
        if url == self.MANIFEST:
            return json.dumps(
                {"config": {"mediaType": self.config}, "layers": [{"digest": self.digest}]}
            ).encode()
        if url == f"{self.BASE}/blobs/{self.digest}":
            return self.layer
        return fake.http_error(url, 404)

    def authorised(self, answer):
        """A step answering `answer` to a request that carries the token, as ghcr.io would."""

        def step(req):
            if fake.auth(req) != "Bearer t":
                return self.registry(req)
            return answer

        return step

    def read(self, *steps, ref="falco-rules:4"):
        self.transport = fake.Transport(*steps, *([self.registry] * 20))
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            return gate.rulesfile(ref, self.transport.bind(gate.registry.http_get))

    def cannot_run(self, *steps):
        with self.assertRaises(SystemExit) as caught:
            self.read(*steps)
        self.assertEqual(caught.exception.code, gate.gatelib.CANNOT_RUN)
        self.assertEqual(gate.failures, [], "a read that failed was reported as a finding")

    def test_a_rule_set_is_read_with_a_token_the_challenge_named(self):
        files = self.read()
        self.assertEqual(files, {"falco_rules.yaml": "- rule: one\n  priority: INFO\n"})
        urls = self.transport.urls()
        token = [u for u in urls if u.startswith("https://ghcr.io/token?")]
        self.assertEqual(len(token), 1)
        self.assertIn(f"scope=repository%3A{self.REPO.replace('/', '%2F')}%3Apull", token[0])
        self.assertEqual(
            [
                fake.auth(r)
                for r in self.transport.requests
                if r.full_url.startswith("https://ghcr.io/token?")
            ],
            [None],
            "the token was asked for with credentials the test did not write",
        )
        self.assertEqual(urls.count(self.MANIFEST), 2)
        self.assertEqual(gate.failures, [])

    def test_a_rate_limit_waits_as_long_as_the_registry_asks(self):
        files = self.read(
            self.registry, self.registry, fake.http_error(self.MANIFEST, 429, {"Retry-After": "7"})
        )
        self.assertIn("falco_rules.yaml", files)
        self.assertEqual(self.transport.waits, [7.0])

    def test_a_rate_limit_that_never_relents_cannot_run(self):
        self.cannot_run(self.registry, self.registry, *[fake.http_error(self.MANIFEST, 429)] * 3)

    def test_a_ref_the_registry_does_not_have_is_a_finding(self):
        files = self.read(ref="falco-rules:99")
        self.assertIsNone(files)
        self.assertEqual(len(gate.failures), 1)
        self.assertIn("does not resolve", gate.failures[0])

    def test_a_manifest_status_other_than_404_cannot_run(self):
        """Only a 404 says the ref is not there. A 403 or a 500 says nothing about it."""
        for code in (403, 500):
            with self.subTest(code=code):
                self.cannot_run(
                    self.registry,
                    self.registry,
                    self.authorised(fake.http_error(self.MANIFEST, code)),
                )

    def test_a_manifest_cut_off_mid_body_cannot_run(self):
        """http.client.IncompleteRead is no OSError; READ_FAILURES is what catches it."""
        self.cannot_run(
            self.registry, self.registry, self.authorised(http.client.IncompleteRead(b"{"))
        )

    def test_a_manifest_that_is_not_json_cannot_run(self):
        self.cannot_run(self.registry, self.registry, self.authorised(b"<html>"))

    def test_a_layer_the_registry_refuses_cannot_run(self):
        blob = f"{self.BASE}/blobs/{self.digest}"
        self.cannot_run(
            self.registry, self.registry, self.registry, self.authorised(fake.http_error(blob, 403))
        )

    def test_a_layer_cut_off_mid_body_cannot_run(self):
        self.cannot_run(
            self.registry,
            self.registry,
            self.registry,
            self.authorised(http.client.IncompleteRead(b"")),
        )

    def test_a_layer_that_does_not_match_its_digest_cannot_run(self):
        self.layer, good = b"tampered", self.layer
        self.digest = "sha256:" + hashlib.sha256(good).hexdigest()
        self.cannot_run()

    def test_a_manifest_of_the_wrong_shape_cannot_run(self):
        """Upstream's manifest is checked, not indexed into: a KeyError, IndexError
        or AttributeError would exit 1 through a traceback, the status of a finding."""
        rulesfile = {"mediaType": gate.RULESFILE_CONFIG}
        shapes = {
            "not an object": [],
            "a config that is not an object": {"config": "rulesfile"},
            "a rule set with no layers": {"config": rulesfile},
            "a rule set with an empty layer list": {"config": rulesfile, "layers": []},
            "a layer that is not an object": {"config": rulesfile, "layers": ["sha256:x"]},
            "a layer with no digest": {"config": rulesfile, "layers": [{"size": 1}]},
        }
        for label, manifest in shapes.items():
            with self.subTest(label):
                gate.failures.clear()
                self.cannot_run(
                    self.registry, self.registry, self.authorised(json.dumps(manifest).encode())
                )

    def test_a_layer_that_is_not_a_rule_set_archive_cannot_run(self):
        """It matches its digest, so it is what upstream published; it is still
        not something this gate can count rules in."""
        self.layer = b"not a tar archive"
        self.digest = "sha256:" + hashlib.sha256(self.layer).hexdigest()
        self.cannot_run()

    def test_a_404_from_the_token_realm_cannot_run(self):
        """The realm issues tokens; its 404 says nothing about whether the ref resolves."""

        def realm_404(req):
            if req.full_url.startswith("https://ghcr.io/token?"):
                return fake.http_error(req.full_url, 404)
            return self.registry(req)

        self.cannot_run(realm_404, realm_404)

    def test_an_artifact_that_is_not_a_rulesfile_installs_no_rules(self):
        """A plugin's config names another media type, and no layer of it is read."""
        self.config = "application/vnd.cncf.falco.plugin.config.v1+json"
        self.assertIsNone(self.read())
        self.assertEqual(gate.failures, [])
        self.assertNotIn(f"{self.BASE}/blobs/{self.digest}", self.transport.urls())


# A chart that renders what the upstream one renders for this gate: Falco's
# ConfigMap and falcoctl's, each built here from the values that configure it.
FALCO_CONFIGMAPS = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: falco
data:
  falco.yaml: |
{{ toYaml .Values.falco | indent 4 }}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: falco-falcoctl
data:
  falcoctl.yaml: |
{{ toYaml .Values.falcoctl.config | indent 4 }}
"""

PLUGIN_CONFIG = "application/vnd.cncf.falco.plugin.config.v1+json"


def rules(count: int, priority: str = "INFO") -> str:
    return yaml.safe_dump(
        [
            {"rule": f"rule {i}", "priority": priority, "condition": "evt.num > 0"}
            for i in range(count)
        ]
    )


@unittest.skipUnless(HAS_HELM, "helm is not on PATH")
class TheGateRunWhole(unittest.TestCase):
    """main() over a fixture tree, its chart and rule sets read by the real client.

    The tests above hold each decision apart. These hold the run: every
    environment's render is read, each installed ref is resolved on the registry
    and counted against what that environment's rules_files reads, and each way
    a stage fails ends the run with the status that failure earns.
    """

    CHARTS = "https://charts.example/falcosecurity"
    VERSION = "7.0.0"
    RULES = "falcosecurity/rules/falco-rules"
    SANDBOX = "falcosecurity/rules/falco-sandbox-rules"
    PLUGIN = "falcosecurity/plugins/plugin/k8smeta"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        self.addon = self.root / "addons" / "security" / "falco"
        self.addon.mkdir(parents=True)
        self.appset = self.root / "applicationsets" / "addons-security.yaml"
        self.appset.parent.mkdir()
        self.appset.write_text(
            yaml.safe_dump(
                {
                    "kind": "ApplicationSet",
                    "spec": {
                        "generators": [
                            {
                                "matrix": {
                                    "generators": [
                                        {"clusters": {}},
                                        {
                                            "list": {
                                                "elements": [
                                                    {
                                                        "appName": "falco",
                                                        "chart": "falco",
                                                        "chartRepo": self.CHARTS,
                                                        "chartVersion": self.VERSION,
                                                    }
                                                ]
                                            }
                                        },
                                    ]
                                }
                            }
                        ]
                    },
                }
            )
        )
        self.values(
            "values.yaml",
            priority="info",
            rules_files=["/etc/falco/falco_rules.yaml", "/etc/falco/rules.d"],
            refs=["falco-rules:4", f"ghcr.io/{self.PLUGIN}:0.3"],
        )
        (self.addon / "values-development.yaml").write_text("{}\n")
        (self.addon / "values-production.yaml").write_text("{}\n")

        chart = fake.chart_archive(
            "falco",
            self.VERSION,
            {"configmaps.yaml": FALCO_CONFIGMAPS},
            values="falco: {}\nfalcoctl:\n  config: {}\n",
        )
        self.charts = fake.ChartRepository(self.CHARTS, {("falco", self.VERSION): chart})
        self.rule_sets = {
            self.RULES: self.oci(self.RULES, "4", {"falco_rules.yaml": rules(90)}),
            self.SANDBOX: self.oci(self.SANDBOX, "4", {"falco-sandbox_rules.yaml": rules(40)}),
            self.PLUGIN: fake.OciRegistry(
                "ghcr.io", self.PLUGIN, "0.3", {}, content=b"plugin", media_type=PLUGIN_CONFIG
            ),
        }
        routes = {self.CHARTS: self.charts, fake.OciRegistry.REALM: self.rule_sets[self.RULES]}
        routes.update({f"https://ghcr.io/v2/{repo}/": reg for repo, reg in self.rule_sets.items()})
        self.hosts = fake.serve(self, registry, routes, self.root / "cache")
        self.failures: list[str] = []
        for patch in (
            mock.patch.object(gate, "ROOT", self.root),
            mock.patch.object(gate, "APPSET", self.appset),
            mock.patch.object(gate, "ADDON", self.addon),
            mock.patch.object(gate, "failures", self.failures),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    @staticmethod
    def oci(repo, tag, files):
        return fake.OciRegistry(
            "ghcr.io", repo, tag, {}, content=_rules_layer(files), media_type=gate.RULESFILE_CONFIG
        )

    def values(self, name, *, priority=None, rules_files=None, refs=None):
        falco = {}
        if priority is not None:
            falco["priority"] = priority
        if rules_files is not None:
            falco["rules_files"] = rules_files
        doc = {"falco": falco}
        if refs is not None:
            doc["falcoctl"] = {"config": {"artifact": {"install": {"refs": refs}}}}
        (self.addon / name).write_text(yaml.safe_dump(doc))

    def run_gate(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:
                rc = gate.main()
            except SystemExit as exc:
                rc = exc.code
        return rc, out.getvalue()

    def test_a_tree_that_loads_every_rule_set_it_installs_passes(self):
        rc, out = self.run_gate()
        self.assertEqual(rc, 0, out)
        self.assertIn("falco rule floor OK", out)
        self.assertIn("loaded/installed development 90/90, production 90/90", out)
        self.assertIn(f"{self.CHARTS}/falco-{self.VERSION}.tgz", self.hosts.urls)
        self.assertNotIn(
            f"https://ghcr.io/v2/{self.PLUGIN}/blobs/{self.rule_sets[self.PLUGIN].content_digest}",
            self.hosts.urls,
            "the plugin's layer was read as though it carried rules",
        )

    def test_a_rule_set_installed_where_falco_does_not_read_fails(self):
        self.values("values-production.yaml", refs=["falco-rules:4", "falco-sandbox-rules:4"])
        rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn(
            "addons/security/falco/values-production.yaml: ref 'falco-sandbox-rules:4' installs "
            "/etc/falco/falco-sandbox_rules.yaml, which falco.rules_files does not name",
            out,
        )
        self.assertNotIn("values-development.yaml", out)

    def test_a_priority_floor_that_drops_rules_below_the_floor_fails(self):
        self.values("values-development.yaml", priority="warning")
        rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn(
            "values-development.yaml: falco.priority is 'warning', stricter than 'info'", out
        )
        self.assertIn(
            "values-development.yaml: 0 rule(s) load at priority 'warning', below the floor of 85. "
            "90 are installed on disk.",
            out,
        )

    def test_a_ref_the_registry_does_not_have_is_a_finding(self):
        self.values("values-production.yaml", refs=["falco-rules:99"])
        rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn("ref 'falco-rules:99' does not resolve", out)
        self.assertIn("values-production.yaml: none of the 1 installed ref(s) is a rule set", out)

    def test_a_registry_that_stays_down_cannot_run(self):
        reg = self.rule_sets[self.RULES]
        reg_call = reg.__call__

        def down(req):
            if req.full_url.startswith(f"{reg.base}/manifests/"):
                return fake.http_error(req.full_url, 503)
            return reg_call(req)

        self.hosts.routes[f"https://ghcr.io/v2/{self.RULES}/"] = down
        rc, out = self.run_gate()
        self.assertEqual(rc, gate.gatelib.CANNOT_RUN, out)
        self.assertIn(f"Cannot run: ghcr.io/{self.RULES}:4 could not be read", out)
        self.assertNotIn("FAIL", out)

    def test_a_tree_with_no_environment_fails(self):
        for env in ("development", "production"):
            (self.addon / f"values-{env}.yaml").unlink()
        rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn(
            "addons/security/falco carries no values-<env>.yaml, so this gate examined no environment",
            out,
        )

    def test_a_priority_falco_does_not_know_fails_and_counts_nothing(self):
        self.values("values-development.yaml", priority="urgent")
        rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn(
            "values-development.yaml: the render sets falco.priority to 'urgent', which is not "
            "one of emergency, alert, critical, error, warning, notice, info, debug, and Falco "
            "refuses to start",
            out,
        )
        self.assertNotIn("values-development.yaml: 0 rule(s) load", out)

    def test_a_render_leaving_the_floor_unset_fails_and_counts_nothing(self):
        self.values(
            "values.yaml",
            rules_files=["/etc/falco/falco_rules.yaml", "/etc/falco/rules.d"],
            refs=["falco-rules:4", f"ghcr.io/{self.PLUGIN}:0.3"],
        )
        rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn(
            "values-development.yaml: the render leaves falco.priority unset, so Falco loads at "
            "its built-in default, debug",
            out,
        )
        self.assertNotIn("values-development.yaml: 0 rule(s) load", out)

    def test_an_environment_installing_no_refs_fails(self):
        self.values("values-production.yaml", refs=[])
        rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn("values-production.yaml: the rendered falcoctl config installs no refs", out)

    def test_a_render_with_no_falcoctl_configmap_cannot_run(self):
        self.charts.charts[("falco", self.VERSION)] = fake.chart_archive(
            "falco",
            self.VERSION,
            {"configmaps.yaml": FALCO_CONFIGMAPS.split("---")[0]},
            values="falco: {}\n",
        )
        rc, out = self.run_gate()
        self.assertEqual(rc, gate.gatelib.CANNOT_RUN, out)
        self.assertIn("the development render produced no ConfigMap carrying falcoctl.yaml", out)


if __name__ == "__main__":
    unittest.main()
