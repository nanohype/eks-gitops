"""Unit tests for scripts/check-druid-runtime.py, the gate on what Druid needs from its chart.

The gate renders each catalog chart that runs Druid and holds four things the
kx seat's kind runs found broken: every runtime.properties line is a whole line
of a values string, the peon PodTemplate names its container as Druid reads the
log, log4j2 logs at info or coarser from the root, and a pod running Jetty's
strict SNI host check is reached only at names the certificate carries. helm is
replaced by a stub that returns the documents a test builds, so no case depends
on helm or on the chart tree on disk.
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import tempfile
import unittest
from typing import Any
from unittest import mock

import yaml
from gateloader import load

gate = load("check-druid-runtime")

IMAGE = "apache/druid:39.0.0@sha256:" + "0" * 64
BASE = "# common\n\ndruid.zk.service.enabled=false\ndruid.monitoring.monitors=[]"


def common(sni: str | None = "false") -> str:
    """The cluster-wide runtime string, setting the strict SNI check as given."""
    return BASE + (f"\n{gate.STRICT_SNI}={sni}" if sni is not None else "")


COMMON = common()
GRACE = "druid.indexer.runner.graceTerminationPeriodSeconds"


def coordinator(grace: str = "90") -> str:
    """A component's runtime string, setting a property Druid binds as a number."""
    return f"druid.service=druid/coordinator\ndruid.tlsPort=8281\n{GRACE}={grace}"


COORDINATOR = coordinator()
TASK = "druid.service=druid/peon\ndruid.tlsPort=8091"
LOG4J2 = '<Configuration><Loggers><Root level="{level}"/></Loggers></Configuration>'


def values(**over) -> dict:
    out = {
        "image": {"uri": IMAGE},
        "runtime": COMMON,
        "coordinator": {"runtime": COORDINATOR},
        "task": {"base": {"runtime": TASK}},
    }
    out.update(over)
    return out


def configmap(name: str, **data) -> dict:
    return {"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": name}, "data": data}


def probes(host: str | None = None) -> dict:
    http: dict = {"path": "/status/health", "port": 8281, "scheme": "HTTPS"}
    if host is not None:
        http["httpHeaders"] = [{"name": "Host", "value": host}]
    return {kind: {"httpGet": dict(http)} for kind in gate.PROBES}


def render(
    *,
    sni: str | None = "false",
    container: str = "main",
    level: str = "info",
    task_runtime: str | None = None,
    probe_host: str | None = None,
    grace: str = "90",
) -> str:
    """What the chart renders, with each thing the gate checks settable."""
    shared = common(sni)
    template = {
        "apiVersion": "v1",
        "kind": "PodTemplate",
        "template": {
            "spec": {
                "containers": [{"name": container}],
                "volumes": [{"name": "task-conf", "configMap": {"name": "task-conf"}}],
            }
        },
    }
    docs = [
        {
            "apiVersion": "cert-manager.io/v1",
            "kind": "Certificate",
            "spec": {"isCA": True, "dnsNames": ["ca.example"]},
        },
        {
            "apiVersion": "cert-manager.io/v1",
            "kind": "Certificate",
            "spec": {"dnsNames": ["*.ns.svc", "localhost"], "ipAddresses": ["127.0.0.1"]},
        },
        configmap("common-conf", **{"common.runtime.properties": shared}),
        configmap(
            "coordinator-conf",
            **{"runtime.properties": coordinator(grace), "log4j2.xml": LOG4J2.format(level=level)},
        ),
        configmap(
            "task-conf",
            **{
                "runtime.properties": task_runtime or f"{shared}\n{TASK}",
                "log4j2.xml": LOG4J2.format(level=level),
            },
        ),
        configmap("task-template", **{"task-base.yaml": yaml.safe_dump(template)}),
        {
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": "coordinator"},
            "spec": {
                "template": {
                    "spec": {
                        "containers": [{"name": "coordinator", **probes(probe_host)}],
                        "volumes": [
                            {"name": "common", "configMap": {"name": "common-conf"}},
                            {"name": "own", "configMap": {"name": "coordinator-conf"}},
                            {"name": "tls", "secret": {"secretName": "druid-tls"}},
                        ],
                    }
                }
            },
        },
    ]
    return yaml.safe_dump_all(docs)


class ATree(unittest.TestCase):
    """A catalog with one chart under a temporary root."""

    def chart(
        self, name: str = "druid", chart_values: dict | None = None, inputs: dict | None = None
    ):
        root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(root, ignore_errors=True))
        chart_dir = root / "catalog" / name / "chart"
        chart_dir.mkdir(parents=True)
        (chart_dir.parent / "values.yaml").write_text(yaml.safe_dump(chart_values or values()))
        (chart_dir.parent / "ci-values.yaml").write_text(
            yaml.safe_dump(inputs or {"hostedId": "ci"})
        )
        return gate.catalog.CatalogChart(root, chart_dir)


class Values(ATree):
    def test_maps_merge_key_by_key_and_scalars_are_replaced(self):
        merged = gate.merge({"a": {"b": 1, "c": 2}, "d": 1}, {"a": {"c": 3}, "d": {"e": 4}})
        self.assertEqual(merged, {"a": {"b": 1, "c": 3}, "d": {"e": 4}})

    def test_the_tenant_inputs_land_over_the_chart_values(self):
        chart = self.chart(inputs={"image": {"pullPolicy": "Always"}})
        merged = gate.merged_values(chart)
        self.assertEqual(merged["image"], {"uri": IMAGE, "pullPolicy": "Always"})

    def test_a_missing_empty_or_non_mapping_file_adds_nothing(self):
        chart = self.chart()
        (chart.chart_dir.parent / "ci-values.yaml").unlink()
        self.assertEqual(gate.merged_values(chart), values())
        (chart.chart_dir.parent / "ci-values.yaml").write_text("")
        self.assertEqual(gate.merged_values(chart), values())
        (chart.chart_dir.parent / "ci-values.yaml").write_text("- a list\n")
        self.assertEqual(gate.merged_values(chart), values())

    def test_the_druid_version_is_the_image_tag(self):
        self.assertEqual(gate.druid_version(values()), "39.0.0")
        self.assertEqual(
            gate.druid_version({"image": {"uri": "docker.io/apache/druid:36.0.0"}}), "36.0.0"
        )

    def test_a_chart_running_no_druid_has_no_version(self):
        for chart_values in (
            {},
            {"image": "apache/druid:39.0.0"},
            {"image": {"uri": 39}},
            {"image": {"uri": "example/druid:39.0.0"}},
            {"image": {"uri": "apache/druid:latest"}},
        ):
            with self.subTest(chart_values=chart_values):
                self.assertIsNone(gate.druid_version(chart_values))

    def test_every_runtime_string_is_found_wherever_it_sits(self):
        tree = {
            "runtime": "a",
            "x": {"runtime": "b", "runtime2": "c"},
            "items": [{"runtime": "d"}, "e"],
            "y": {"runtime": {"runtime": "f"}},
        }
        self.assertEqual(gate.runtime_strings(tree), ["a", "b", "d", "f"])


class Properties(unittest.TestCase):
    def test_keys_values_and_the_lines_that_hold_none(self):
        text = "# comment\n! bang\n\n  a.b = 1\nc:2\nd 3\n=orphan\nflag\n"
        self.assertEqual(gate.properties(text), {"a.b": "1", "c": "2", "d": "3", "flag": ""})

    def test_the_strict_sni_value_reads_as_a_boolean_or_as_neither(self):
        self.assertIs(gate.strict_sni(" TRUE "), True)
        self.assertIs(gate.strict_sni("false"), False)
        self.assertIsNone(gate.strict_sni("off"))

    def test_both_names_druid_reads_a_properties_file_by_are_read(self):
        cm = configmap(
            "c",
            **{"common.runtime.properties": "a=1", "runtime.properties": "b=2", "jvm.config": "-x"},
        )
        self.assertEqual(
            gate.properties_files(cm),
            [("common.runtime.properties", "a=1"), ("runtime.properties", "b=2")],
        )
        self.assertEqual(gate.properties_files({"kind": "ConfigMap", "data": None}), [])
        self.assertEqual(gate.properties_files(configmap("c", **{"runtime.properties": 1})), [])

    def test_documents_keep_mappings_and_name_what_has_no_name(self):
        docs = gate.documents("---\nkind: A\n---\n- a list\n---\n")
        self.assertEqual(docs, [{"kind": "A"}])
        self.assertEqual(gate.name_of(docs[0]), "?")


class TheRuntimeLines(unittest.TestCase):
    def run_check(self, manifests: str, sources: list[str]) -> tuple[list[str], Any]:
        corpus = gate.Corpus()
        found = gate.check_properties("c (dev)", gate.documents(manifests), sources, corpus)
        return found, corpus

    def test_lines_that_each_come_whole_from_a_values_string_pass(self):
        found, corpus = self.run_check(render(), [COMMON, COORDINATOR, TASK])
        self.assertEqual(found, [])
        self.assertEqual(corpus.properties, 3)

    def test_a_header_glued_onto_a_line_is_named(self):
        glued = f"{BASE}    |-\n{TASK}"
        found, _ = self.run_check(render(sni=None, task_runtime=glued), [BASE, COORDINATOR, TASK])
        self.assertEqual(len(found), 1, found)
        self.assertIn(
            "ConfigMap task-conf, runtime.properties line 4, 'druid.monitoring.monitors=[]    |-'",
            found[0],
        )
        self.assertIn("join the strings in one block instead", found[0])

    def test_a_values_line_that_reaches_no_file_is_named(self):
        found, _ = self.run_check(render(sni=None), [BASE, COORDINATOR, TASK, "druid.extra=1"])
        self.assertEqual(
            found,
            [
                "c (dev): 'druid.extra=1', a line of a runtime string in the chart's values, reaches no runtime.properties."
            ],
        )


class ThePeonLogContainer(unittest.TestCase):
    def templates(self, manifests: str):
        return gate.pod_templates("c (dev)", gate.documents(manifests))

    def test_a_peon_container_named_main_passes(self):
        found, problems = self.templates(render())
        self.assertEqual(problems, [])
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].peon)
        self.assertEqual(gate.check_log_container(found), [])

    def test_a_peon_container_under_any_other_name_is_named(self):
        found, _ = self.templates(render(container="druid-task"))
        (problem,) = gate.check_log_container(found)
        self.assertIn(
            "ConfigMap task-template, task-base.yaml: the peon's containers are named ['druid-task']",
            problem,
        )
        self.assertIn(
            f"only from the one named 'main' ({gate.PEON_LOG_SOURCE} at druid-39.0.0)", problem
        )

    def test_only_yaml_keys_holding_a_pod_template_are_read(self):
        docs = [
            configmap(
                "m", **{"a.yaml": "kind: Pod\n", "b.yml": "- x\n", "c.txt": "kind: PodTemplate\n"}
            ),
            {"kind": "ConfigMap", "metadata": {"name": "n"}, "data": {"d.yaml": 1}},
        ]
        self.assertEqual(gate.pod_templates("c (dev)", docs), ([], []))

    def test_a_yaml_key_that_does_not_parse_is_named(self):
        docs = [configmap("m", **{"a.yaml": "a: [\n"})]
        found, problems = gate.pod_templates("c (dev)", docs)
        self.assertEqual(found, [])
        self.assertEqual(len(problems), 1)
        self.assertIn("c (dev): ConfigMap m, a.yaml does not parse as YAML", problems[0])


class TheRootLogLevel(unittest.TestCase):
    def levels(self, *texts: str) -> tuple[list[str], Any]:
        corpus = gate.Corpus()
        docs = [configmap(f"c{i}", **{"log4j2.xml": t}) for i, t in enumerate(texts)]
        docs.append(configmap("none", **{"jvm.config": "-x"}))
        return gate.check_log_level("c (dev)", docs, corpus), corpus

    def test_info_and_coarser_pass(self):
        found, corpus = self.levels(
            *(LOG4J2.format(level=lv) for lv in ("info", "WARN", "error", "fatal", "off"))
        )
        self.assertEqual(found, [])
        self.assertEqual(corpus.log4j2, 5)

    def test_a_root_finer_than_info_is_named(self):
        found, _ = self.levels(LOG4J2.format(level="debug"), LOG4J2.format(level="TRACE"))
        self.assertEqual(len(found), 2)
        self.assertIn("c (dev): ConfigMap c0, log4j2.xml logs at debug from the root", found[0])
        self.assertIn("logs at TRACE from the root", found[1])

    def test_a_root_with_no_level_and_a_file_with_no_root_are_named(self):
        found, _ = self.levels(
            "<Configuration><Loggers><Root/></Loggers></Configuration>",
            "<Configuration><Loggers/></Configuration>",
        )
        self.assertEqual(
            [
                p.endswith("names no root level. Set the root logger's level to info.")
                for p in found
            ],
            [True, True],
        )

    def test_a_file_that_does_not_parse_is_named(self):
        (found,), _ = self.levels("<Configuration>")
        self.assertIn("c (dev): ConfigMap c0, log4j2.xml does not parse as XML", found)


class TheNumbers(unittest.TestCase):
    def check(self, **data):
        return gate.check_numbers("c (dev)", [configmap("overlord-conf", **data)])

    def test_a_whole_number_passes_wherever_druid_reads_it(self):
        data = {"runtime.properties": f"{GRACE}=90", "common.runtime.properties": f"{GRACE}=-1"}
        self.assertEqual(self.check(**data), [])

    def test_a_period_where_druid_binds_a_number_is_named(self):
        (problem,) = self.check(**{"runtime.properties": f"{GRACE}=PT90S"})
        self.assertIn(
            f"c (dev): ConfigMap overlord-conf, runtime.properties: {GRACE}=PT90S. Druid 39.0.0 "
            "binds it as a whole number of seconds (KubernetesTaskRunnerStaticConfig.java:80-84)",
            problem,
        )
        self.assertIn("stops the process at startup", problem)

    def test_a_period_on_a_property_druid_binds_as_a_period_passes(self):
        data = {"runtime.properties": "druid.indexer.runner.maxTaskDuration=PT6H"}
        self.assertEqual(self.check(**data), [])


class Certificates(unittest.TestCase):
    def test_only_server_certificates_from_cert_manager_count(self):
        docs = [
            {
                "apiVersion": "cert-manager.io/v1",
                "kind": "Certificate",
                "spec": {"isCA": True, "dnsNames": ["ca"]},
            },
            {
                "apiVersion": "cert-manager.io/v1",
                "kind": "Certificate",
                "spec": {"dnsNames": ["A.example"], "ipAddresses": ["127.0.0.1", "not-an-ip"]},
            },
            {
                "apiVersion": "cert-manager.io.example/v1",
                "kind": "Certificate",
                "spec": {"dnsNames": ["look-alike"]},
            },
            {"apiVersion": "v1", "kind": "Secret"},
        ]
        names, addresses = gate.certified(docs)
        self.assertEqual(names, {"a.example"})
        self.assertEqual({str(a) for a in addresses}, {"127.0.0.1"})

    def test_a_host_is_covered_as_jetty_matches_it(self):
        names, addresses = gate.certified(gate.documents(render()))
        for host, covered in (
            ("localhost", True),
            ("LOCALHOST", True),
            ("ns.svc", True),
            ("pod.ns.svc", True),
            ("a.pod.ns.svc", False),
            ("127.0.0.1", True),
            ("10.0.0.1", False),
            ("elsewhere", False),
        ):
            with self.subTest(host=host):
                self.assertIs(gate.covers(names, addresses, host), covered)

    def test_a_host_header_loses_its_port_and_brackets(self):
        self.assertEqual(gate.server_name("localhost:8281"), "localhost")
        self.assertEqual(gate.server_name("[::1]:8281"), "::1")
        self.assertEqual(gate.server_name(" ::1 "), "::1")


class Probes(unittest.TestCase):
    def test_the_host_a_probe_sends(self):
        self.assertEqual(
            gate.probe_host(
                {"httpHeaders": [{"name": "X-A", "value": "a"}, {"name": "host", "value": "b:1"}]}
            ),
            "b",
        )
        self.assertEqual(gate.probe_host({"host": "c"}), "c")
        self.assertIsNone(gate.probe_host({"httpHeaders": [{"name": "X-A", "value": "a"}]}))

    def test_only_https_http_get_probes_are_read(self):
        spec = {
            "containers": [
                {
                    "name": "a",
                    "startupProbe": {"httpGet": {"scheme": "https"}},
                    "readinessProbe": {"httpGet": {}},
                },
                {"name": "b", "livenessProbe": {"tcpSocket": {"port": 1}}},
                {},
            ]
        }
        self.assertEqual(
            list(gate.https_probes(spec)), [("a", "startupProbe", {"scheme": "https"})]
        )

    def test_only_workload_kinds_carry_pods(self):
        docs = [
            {
                "kind": "Deployment",
                "metadata": {"name": "d"},
                "spec": {"template": {"spec": {"containers": []}}},
            },
            {"kind": "Job", "metadata": {"name": "j"}},
            {"kind": "Service", "metadata": {"name": "s"}},
        ]
        pods = gate.workload_pods("c (dev)", docs)
        self.assertEqual(
            [(p.where, p.spec, p.peon) for p in pods],
            [("c (dev): Deployment d", {"containers": []}, False), ("c (dev): Job j", {}, False)],
        )


class StrictSni(unittest.TestCase):
    def run_check(self, manifests: str) -> tuple[list[str], Any]:
        docs = gate.documents(manifests)
        templates, _ = gate.pod_templates("c (dev)", docs)
        corpus = gate.Corpus()
        found = gate.check_sni(gate.workload_pods("c (dev)", docs) + templates, docs, corpus)
        return found, corpus

    def test_with_the_check_off_nothing_is_required(self):
        found, corpus = self.run_check(render(sni="false"))
        self.assertEqual(found, [])
        self.assertEqual(corpus.https_probes, 3)

    def test_with_the_check_on_by_default_each_probe_at_the_pod_ip_and_the_peon_are_named(self):
        found, _ = self.run_check(render(sni=None))
        self.assertEqual(len(found), 4, found)
        self.assertIn(
            "c (dev): StatefulSet coordinator: container coordinator's startupProbe reaches port 8281 at the pod's IP",
            found[0],
        )
        self.assertIn('Jetty answers it 400 "Invalid SNI"', found[0])
        self.assertIn(
            f"the overlord reaches a peon at its pod IP ({gate.PEON_LOCATION_SOURCE} at druid-39.0.0)",
            found[3],
        )

    def test_with_the_check_on_a_probe_host_the_certificate_names_passes(self):
        found, _ = self.run_check(render(sni="true", probe_host="localhost:8281"))
        self.assertEqual(len(found), 1, found)
        self.assertIn("the overlord reaches a peon at its pod IP", found[0])

    def test_with_the_check_on_a_probe_host_the_certificate_does_not_name_is_named(self):
        found, _ = self.run_check(render(sni="true", probe_host="druid.example"))
        self.assertIn(
            "container coordinator's startupProbe sends Host 'druid.example', which no certificate here names",
            found[0],
        )

    def test_a_value_that_is_neither_true_nor_false_is_named(self):
        found, _ = self.run_check(render(sni="sometimes"))
        self.assertEqual(len(found), 2)
        self.assertIn(
            f"{gate.STRICT_SNI} is 'sometimes', which is neither true nor false", found[0]
        )

    def test_a_pod_whose_configmaps_set_it_both_ways_is_named(self):
        docs = gate.documents(render(sni="false"))
        for doc in docs:
            if gate.name_of(doc) == "coordinator-conf":
                doc["data"]["runtime.properties"] += f"\n{gate.STRICT_SNI}=true"
        corpus = gate.Corpus()
        found = gate.check_sni(gate.workload_pods("c (dev)", docs), docs, corpus)
        self.assertEqual(
            found,
            [
                f"c (dev): StatefulSet coordinator: the ConfigMaps it mounts set {gate.STRICT_SNI} both true and false. Set it in one place."
            ],
        )


class TheChart(ATree):
    def check(self, chart_values: dict | None = None, renders: dict | None = None):
        chart = self.chart(chart_values=chart_values)
        merged = gate.merged_values(chart)

        def fake(c, env):
            answer = (renders or {}).get(env, render())
            if isinstance(answer, Exception):
                raise answer
            return answer

        with mock.patch.object(gate.catalog, "render", fake):
            return gate.check_chart(chart, merged, gate.druid_version(merged))

    def test_a_chart_holding_all_five_has_no_finding_and_says_what_it_read(self):
        found, summary = self.check()
        self.assertEqual(found, [])
        envs = len(gate.ENVIRONMENTS)
        self.assertTrue(summary.startswith("catalog/druid/chart (Druid 39.0.0): "), summary)
        self.assertIn(
            f"{3 * envs} runtime.properties, {envs} PodTemplates, {2 * envs} log4j2.xml and {3 * envs} HTTPS probes across {envs} environments",
            summary,
        )

    def test_a_druid_version_nobody_read_the_source_at_is_named(self):
        found, _ = self.check(chart_values=values(image={"uri": "apache/druid:40.0.0"}))
        self.assertEqual(len(found), 1)
        self.assertIn(
            "catalog/druid/chart runs Druid 40.0.0, and checks 2, 4 and 5 rest on Druid's source read at 39.0.0",
            found[0],
        )
        self.assertIn("at druid-40.0.0, then move DRUID_READ_AT", found[0])

    def test_a_render_that_fails_is_named_and_the_other_environments_still_run(self):
        env = gate.ENVIRONMENTS[0]
        found, summary = self.check(renders={env: gate.catalog.RenderFailed("Error: broken")})
        self.assertEqual(found, [f"catalog/druid/chart ({env}) did not render:\nError: broken"])
        self.assertIn(f"across {len(gate.ENVIRONMENTS)} environments", summary)

    def test_each_defect_is_named_in_every_environment_and_nothing_else_is(self):
        envs = len(gate.ENVIRONMENTS)
        for kwargs, needles in (
            ({"container": "druid-task"}, {"the peon's containers are named ['druid-task']": 1}),
            ({"level": "debug"}, {"logs at debug from the root": 2}),
            (
                {"sni": None},
                {
                    "at the pod's IP, which no certificate here names": 3,
                    "the overlord reaches a peon at its pod IP": 1,
                },
            ),
            ({"grace": "PT90S"}, {"binds it as a whole number of seconds": 1}),
        ):
            with self.subTest(kwargs=kwargs):
                found, _ = self.check(
                    chart_values=values(
                        runtime=common(kwargs.get("sni", "false")),
                        coordinator={"runtime": coordinator(str(kwargs.get("grace", "90")))},
                    ),
                    renders=dict.fromkeys(gate.ENVIRONMENTS, render(**kwargs)),
                )
                for needle, each in needles.items():
                    self.assertEqual(sum(needle in p for p in found), each * envs, found)
                self.assertEqual(len(found), sum(needles.values()) * envs, found)

    def test_a_chart_rendering_none_of_what_a_check_reads_is_named(self):
        empty = yaml.safe_dump_all([{"kind": "Service", "metadata": {"name": "s"}}])
        found, _ = self.check(
            chart_values=values(runtime="", coordinator={}, task={}),
            renders=dict.fromkeys(gate.ENVIRONMENTS, empty),
        )
        self.assertEqual(
            found,
            [
                "catalog/druid/chart renders no runtime.properties in any environment, so check 1 read nothing.",
                "catalog/druid/chart renders no PodTemplate for the Kubernetes task runner in any environment, so check 2 read nothing.",
                "catalog/druid/chart renders no log4j2.xml in any environment, so check 3 read nothing.",
            ],
        )

    def test_a_render_that_ran_out_of_time_propagates(self):
        with self.assertRaises(gate.catalog.CannotRender):
            self.check(
                renders={gate.ENVIRONMENTS[0]: gate.catalog.CannotRender("helm ran past 120s")}
            )


class Main(ATree):
    def run_main(self, charts, renders: dict | None = None) -> tuple[int, str]:
        def fake(c, env):
            answer = (renders or {}).get(env, render())
            if isinstance(answer, Exception):
                raise answer
            return answer

        out = io.StringIO()
        with (
            mock.patch.object(gate.gatelib, "require") as require,
            mock.patch.object(gate.catalog, "discover", return_value=charts),
            mock.patch.object(gate.catalog, "render", fake),
            contextlib.redirect_stdout(out),
        ):
            code = gate.main()
        require.assert_called_once_with("helm")
        return code, out.getvalue()

    def test_a_clean_catalog_passes_and_says_what_it_read(self):
        code, said = self.run_main([self.chart()])
        self.assertEqual(code, 0)
        self.assertIn("ok: catalog/druid/chart (Druid 39.0.0): ", said)

    def test_a_catalog_with_no_druid_cannot_run(self):
        code, said = self.run_main(
            [self.chart(name="web", chart_values={"image": {"uri": "nginx:1"}})]
        )
        self.assertEqual(code, gate.gatelib.CANNOT_RUN)
        self.assertIn(
            "Cannot run: no chart matching catalog/*/chart runs an apache/druid image", said
        )

    def test_a_finding_fails_the_run_and_is_listed(self):
        code, said = self.run_main(
            [self.chart()], renders=dict.fromkeys(gate.ENVIRONMENTS, render(level="debug"))
        )
        self.assertEqual(code, 1)
        self.assertIn(
            "The catalog's Druid chart renders something Druid cannot run as it is:", said
        )
        self.assertIn("  - catalog/druid/chart (", said)
        self.assertNotIn("ok:", said)

    def test_a_render_that_ran_out_of_time_cannot_run(self):
        code, said = self.run_main(
            [self.chart()],
            renders={
                gate.ENVIRONMENTS[0]: gate.catalog.CannotRender("helm template ran past the 120s")
            },
        )
        self.assertEqual(code, gate.gatelib.CANNOT_RUN)
        self.assertIn(
            "Cannot run: helm template ran past the 120s. This gate reached no verdict on catalog/druid/chart.",
            said,
        )


class TheRealTree(unittest.TestCase):
    """The tree on disk runs the Druid version this gate's source lines were read at."""

    def test_the_catalog_runs_the_druid_version_the_gate_was_read_at(self):
        (chart,) = [c for c in gate.catalog.discover() if gate.druid_version(gate.merged_values(c))]
        self.assertEqual(gate.druid_version(gate.merged_values(chart)), gate.DRUID_READ_AT)


if __name__ == "__main__":
    unittest.main()
