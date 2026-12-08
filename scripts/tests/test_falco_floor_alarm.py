"""Unit tests for the floor-alarm gate.

The gate answers "do Falco's detections reach CloudWatch the way landing-zone's
floor-tier page and ticket read them?". Its own failure mode is a false
negative: passing a route on which Falco's records land in another group, raw,
or without their container's name, or on which the counter arrives under
another name, without a dimension the alarm selects on, past CloudWatch's
dimension limit, or with a rule's first match dropped, each of which leaves a
page or a ticket silent. These hold every decision that could produce one,
against collector configs and Falco renders built here, and main() whole
against stand-ins for the renders and the rule sets.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import io
import json
import pathlib
import tempfile
import unittest
from types import SimpleNamespace
from typing import Any
from unittest import mock

import yaml
from gateloader import load

gate = load("check-falco-floor-alarm")

METRIC = "falcosecurity_falco_rules_matches_total"
CONTRACT = gate.Contract(
    namespace="Platform/OTel",
    metric=METRIC,
    dimensions=("ClusterName", "priority"),
    priorities=("0", "1", "2"),
    first_value_retained=True,
    max_dimensions=30,
)


PAGE = gate.PageContract(
    log_group="/aws/otel/<cluster>/logs",
    raw_log=False,
    container_attribute="k8s.container.name",
    container="falco",
    json_output=True,
    priorities=("Emergency", "Alert", "Critical"),
    body_encoding="json-string",
)
FALCO_LOG = "/var/log/pods/falco_falco-abcde_00000000-0000-0000-0000-000000000000/falco/0.log"
FALCO_CONFIG = {"priority": "info", "json_output": True, "stdout_output": {"enabled": True}}


def file_log(**overrides) -> dict:
    """The node agent's file log receiver as the chart's logsCollection preset writes it."""
    spec = {
        "exclude": ["/var/log/pods/otel-agent_otel-agent*_*/opentelemetry-collector/*.log"],
        "include": ["/var/log/pods/*/*/*.log"],
        "include_file_path": True,
        "operators": [{"id": "container-parser", "type": "container"}],
    }
    spec.update(overrides)
    return spec


def falco_docs(container: str = "falco", kind: str = "DaemonSet") -> list[dict]:
    """Falco's render as far as the page's route reads it: the workload running its container."""
    containers = [{"name": container}, {"name": "falcoctl-artifact-follow"}]
    return [
        {"kind": "ServiceAccount", "metadata": {"name": "falco"}},
        {
            "kind": kind,
            "metadata": {"name": "falco"},
            "spec": {"template": {"spec": {"containers": containers}}},
        },
    ]


def agent(**job_overrides) -> dict:
    """The node agent's collector config, with the Falco job as this catalog writes it."""
    job = {
        "job_name": "falco",
        "relabel_configs": [
            {"source_labels": ["a"], "regex": "falco;web", "action": "keep"},
            {"source_labels": ["__meta_kubernetes_namespace"], "target_label": "namespace"},
            {"source_labels": ["__meta_kubernetes_pod_name"], "target_label": "pod"},
            {"source_labels": ["__meta_kubernetes_pod_node_name"], "target_label": "node"},
        ],
    }
    job.update(job_overrides)
    return {
        "receivers": {
            "otlp": {},
            "file_log": file_log(),
            "prometheus": {"config": {"scrape_configs": [{"job_name": "kubernetes-pods"}, job]}},
        },
        "exporters": {
            "debug": {},
            "otlp_grpc": {"endpoint": GATEWAY_ENDPOINT, "tls": {"insecure": True}},
        },
        "service": {
            "pipelines": {
                "metrics": {
                    "receivers": ["prometheus"],
                    "processors": ["memory_limiter", "k8s_attributes", "batch"],
                    "exporters": ["otlp_grpc"],
                },
                "logs": {
                    "receivers": ["file_log"],
                    "processors": ["memory_limiter", "k8s_attributes", "batch"],
                    "exporters": ["otlp_grpc"],
                },
                "traces": {"receivers": ["otlp"], "processors": ["transform/x"]},
            }
        },
    }


SETS = ["ClusterName", "ServiceName", "ServiceNamespace", "K8sNamespace"]


def transform() -> dict:
    return {
        "error_mode": "ignore",
        "metric_statements": [
            {
                "context": "datapoint",
                "statements": [f'set(attributes["{k}"], "x")' for k in SETS],
            }
        ],
    }


def emf(**overrides) -> dict:
    spec = {"namespace": "Platform/OTel", "retain_initial_value_of_delta_metric": False}
    spec.update(overrides)
    return spec


GATEWAY_ENDPOINT = "otel-gateway.monitoring.svc.cluster.local:4317"
POD_LABELS = {"app.kubernetes.io/name": "opentelemetry-collector", "component": "gateway"}


def service(name: str, port: dict, selector: dict | None = None, **spec) -> dict:
    return {
        "kind": "Service",
        "metadata": {"name": name, "namespace": "monitoring"},
        "spec": {
            "selector": POD_LABELS if selector is None else selector,
            "ports": [port],
            **spec,
        },
    }


def gateway_docs(*services: dict) -> list[dict]:
    """The floor gateway's render as far as its OTLP receiver's Services go."""
    deployment = {
        "kind": "Deployment",
        "metadata": {"name": "otel-gateway"},
        "spec": {
            "template": {
                "metadata": {"labels": {**POD_LABELS, "extra": "x"}},
                "spec": {
                    "containers": [
                        {"name": "c", "ports": [{"name": "otlp", "containerPort": 4317}]}
                    ]
                },
            }
        },
    }
    if not services:
        services = (
            service("otel-gateway", {"name": "otlp", "port": 4317, "targetPort": 4317}),
            service("telemetry", {"name": "otlp-http", "port": 4318, "targetPort": 4318}),
        )
    return [{"kind": "ConfigMap"}, deployment, *services]


def gateway() -> dict:
    """The floor gateway's collector config, the two routes as this catalog writes them."""
    return {
        "receivers": {
            "otlp": {
                "protocols": {
                    "grpc": {"endpoint": "${env:MY_POD_IP}:4317"},
                    "http": {"endpoint": "${env:MY_POD_IP}:4318"},
                }
            }
        },
        "processors": {
            "memory_limiter": {},
            "batch": {},
            "k8s_attributes": {},
            "transform/emf-dimensions": transform(),
            "filter/falco-rule-matches": {
                "error_mode": "ignore",
                "metrics": {"metric": [f'name != "{METRIC}"']},
            },
            "filter/except-falco-rule-matches": {
                "error_mode": "ignore",
                "metrics": {"metric": [f'name == "{METRIC}"']},
            },
        },
        "exporters": {
            "awsemf": emf(),
            "awsemf/falco-rule-matches": emf(retain_initial_value_of_delta_metric=True),
            "awscloudwatchlogs": {
                "log_group_name": "/aws/otel/${env:CLUSTER_NAME}/logs",
                "log_retention": 30,
            },
        },
        "service": {
            "pipelines": {
                "metrics": {
                    "receivers": ["otlp"],
                    "processors": [
                        "memory_limiter",
                        "k8s_attributes",
                        "filter/except-falco-rule-matches",
                        "transform/emf-dimensions",
                        "batch",
                    ],
                    "exporters": ["awsemf"],
                },
                "metrics/falco-rule-matches": {
                    "receivers": ["otlp"],
                    "processors": [
                        "memory_limiter",
                        "k8s_attributes",
                        "filter/falco-rule-matches",
                        "transform/emf-dimensions",
                        "batch",
                    ],
                    "exporters": ["awsemf/falco-rule-matches", "debug"],
                },
                "metrics/self": {"receivers": ["prometheus"], "exporters": ["awsemf"]},
                "logs": {
                    "receivers": ["otlp"],
                    "processors": ["memory_limiter", "k8s_attributes", "batch"],
                    "exporters": ["awscloudwatchlogs"],
                },
            }
        },
    }


ENDPOINTS = gate.gateway_endpoints(gateway(), gateway_docs(), "monitoring", "otel-agent")


class TheContract(unittest.TestCase):
    def write(self, text: str) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = pathlib.Path(tmp.name) / "contract.json"
        path.write_text(text)
        return path

    def test_the_shipped_contract_reads(self):
        contract = gate.load_contract()
        self.assertIsInstance(contract, gate.Contract)
        assert isinstance(contract, gate.Contract)
        self.assertEqual(contract.metric, METRIC)
        self.assertTrue(contract.first_value_retained)

    def test_a_contract_that_is_not_json_is_a_finding(self):
        self.assertIn("cannot be read", gate.load_contract(self.write("{")))

    def test_a_missing_contract_is_a_finding(self):
        self.assertIn("cannot be read", gate.load_contract(pathlib.Path("/nonexistent.json")))

    def test_a_contract_missing_a_field_is_a_finding(self):
        self.assertIn("lacks or misshapes", gate.load_contract(self.write('{"namespace": "x"}')))

    def test_a_contract_with_a_scalar_where_a_list_goes_is_a_finding(self):
        raw = json.loads(gate.CONTRACT.read_text())
        raw["dimensions"] = 7
        self.assertIn("lacks or misshapes", gate.load_contract(self.write(json.dumps(raw))))

    def test_a_contract_with_a_string_for_a_list_is_a_finding(self):
        for key, value in (("dimensions", "ClusterName"), ("priorities", "012")):
            with self.subTest(key=key):
                raw = json.loads(gate.CONTRACT.read_text())
                raw[key] = value
                self.assertIn("lacks or misshapes", gate.load_contract(self.write(json.dumps(raw))))

    def test_a_contract_with_a_string_for_a_flag_is_a_finding(self):
        for key, value in (("firstValueRetained", "yes"), ("maxDimensions", "30")):
            with self.subTest(key=key):
                raw = json.loads(gate.CONTRACT.read_text())
                raw[key] = value
                self.assertIn("must be a boolean", gate.load_contract(self.write(json.dumps(raw))))


class TheTicketAndThePage(unittest.TestCase):
    def test_the_shipped_contracts_read_the_same_detections(self):
        contract, page = gate.load_contract(), gate.load_page_contract()
        assert isinstance(contract, gate.Contract) and isinstance(page, gate.PageContract)
        self.assertEqual(gate.ticket_backs_page(contract, page), [])

    def test_falco_numbers_a_priority_by_its_place_in_falcos_order(self):
        page = dataclasses.replace(PAGE, priorities=("Error", "Debug"))
        contract = dataclasses.replace(CONTRACT, priorities=("3", "7"))
        self.assertEqual(gate.ticket_backs_page(contract, page), [])

    def test_a_ticket_missing_a_priority_the_page_reads_is_a_finding(self):
        contract = dataclasses.replace(CONTRACT, priorities=("0", "1"))
        self.assertEqual(
            gate.ticket_backs_page(contract, PAGE),
            [
                "the page reads Critical events and the ticket does not read priority 2, Falco's "
                "number for Critical, so no ticket backs those pages"
            ],
        )

    def test_a_ticket_reading_a_priority_the_page_does_not_is_a_finding(self):
        contract = dataclasses.replace(CONTRACT, priorities=("0", "1", "2", "3"))
        self.assertEqual(
            gate.ticket_backs_page(contract, PAGE),
            [
                "the ticket reads priority 3 (error), which the page does not read, so it tickets "
                "detections no page raised"
            ],
        )

    def test_a_priority_falco_never_writes_on_the_counter_is_a_finding(self):
        for written in ("Critical", "02", "8", "-1"):
            with self.subTest(written=written):
                contract = dataclasses.replace(CONTRACT, priorities=("0", "1", "2", written))
                self.assertEqual(
                    gate.ticket_backs_page(contract, PAGE),
                    [
                        f"the ticket reads priority {written!r} on the counter, which Falco never "
                        f"writes: the label is a priority's number, 0 (emergency) to 7 (debug)"
                    ],
                )

    def test_a_page_name_falco_does_not_write_is_left_to_falcos_own_finding(self):
        page = dataclasses.replace(PAGE, priorities=("Emergency", "Alert", "Critical", "Urgent"))
        self.assertEqual(gate.ticket_backs_page(CONTRACT, page), [])


class ThePageContract(unittest.TestCase):
    def write(self, text: str) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = pathlib.Path(tmp.name) / "page.json"
        path.write_text(text)
        return path

    def test_the_shipped_page_contract_reads(self):
        self.assertEqual(gate.load_page_contract(), PAGE)

    def test_a_page_contract_that_is_not_json_is_a_finding(self):
        self.assertIn("cannot be read", gate.load_page_contract(self.write("{")))

    def test_a_missing_page_contract_is_a_finding(self):
        self.assertIn("cannot be read", gate.load_page_contract(pathlib.Path("/nonexistent.json")))

    def test_a_page_contract_missing_a_field_is_a_finding(self):
        self.assertIn(
            "lacks or misshapes", gate.load_page_contract(self.write('{"rawLog": false}'))
        )

    def test_a_page_contract_that_is_not_an_object_is_a_finding(self):
        self.assertIn("lacks or misshapes", gate.load_page_contract(self.write("[1]")))

    def test_a_page_contract_with_a_string_for_a_flag_is_a_finding(self):
        for key in ("rawLog", "jsonOutput"):
            with self.subTest(key=key):
                raw = json.loads(gate.PAGE_CONTRACT.read_text())
                raw[key] = "false"
                self.assertIn(
                    "must be booleans", gate.load_page_contract(self.write(json.dumps(raw)))
                )


class ThePageContractsReadingOfFalco(unittest.TestCase):
    def write(self, **changes) -> pathlib.Path:
        raw = json.loads(gate.PAGE_CONTRACT.read_text())
        raw.update(changes)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = pathlib.Path(tmp.name) / "page.json"
        path.write_text(json.dumps(raw))
        return path

    def test_a_page_contract_with_a_string_for_a_list_is_a_finding(self):
        page = gate.load_page_contract(self.write(priorities="Critical"))
        self.assertIn("lacks or misshapes", page)

    def test_a_page_contract_with_a_body_the_gate_does_not_hold_is_a_finding(self):
        page = gate.load_page_contract(self.write(bodyEncoding="raw"))
        self.assertIn("bodyEncoding 'raw' is not one this gate holds (json-string)", page)

    def test_a_json_string_body_needs_json_output_and_no_raw_log(self):
        for changes in ({"rawLog": True}, {"jsonOutput": False}):
            with self.subTest(changes=changes):
                page = gate.load_page_contract(self.write(**changes))
                self.assertIn("a json-string body needs rawLog false and jsonOutput true", page)


class TheCollectorConfig(unittest.TestCase):
    def manifest(self, *docs) -> str:
        return yaml.safe_dump_all(list(docs))

    def test_the_relay_key_of_a_config_map_is_read(self):
        cm = {"kind": "ConfigMap", "data": {"relay": yaml.safe_dump({"receivers": {}})}}
        found = gate.collector_config(self.manifest({"kind": "Service"}, None, cm))
        self.assertEqual(found, {"receivers": {}})

    def test_a_render_without_a_relay_carries_no_config(self):
        cm = {"kind": "ConfigMap", "data": {"other": "x"}}
        self.assertIsNone(gate.collector_config(self.manifest(cm, {"kind": "ConfigMap"})))

    def test_a_relay_that_is_not_a_mapping_carries_no_config(self):
        cm = {"kind": "ConfigMap", "data": {"relay": "- a\n- b\n"}}
        self.assertIsNone(gate.collector_config(self.manifest(cm)))

    def test_a_component_kind_is_the_part_before_the_slash(self):
        self.assertEqual(gate.kind("awsemf/falco-rule-matches"), "awsemf")
        self.assertEqual(gate.kind("awsemf"), "awsemf")


class TheAgentRoute(unittest.TestCase):
    def test_the_catalogs_falco_scrape_adds_three_labels(self):
        targets, findings = gate.agent_route(agent(), METRIC, ENDPOINTS)
        self.assertEqual((targets, findings), ({"namespace", "pod", "node"}, []))

    def test_no_falco_scrape_cannot_be_followed(self):
        cfg = agent()
        cfg["receivers"]["prometheus"] = None
        targets, findings = gate.agent_route(cfg, METRIC, ENDPOINTS)
        self.assertEqual(targets, set())
        self.assertIn("declares 0 scrape job(s) named 'falco'", findings[0])

    def test_two_falco_scrapes_cannot_be_followed(self):
        cfg = agent()
        cfg["receivers"]["prometheus/again"] = copy.deepcopy(cfg["receivers"]["prometheus"])
        _, findings = gate.agent_route(cfg, METRIC, ENDPOINTS)
        self.assertIn("declares 2 scrape job(s)", findings[0])

    def test_a_receiver_that_trims_suffixes_renames_the_counter(self):
        cfg = agent()
        cfg["receivers"]["prometheus"]["trim_metric_suffixes"] = True
        _, findings = gate.agent_route(cfg, METRIC, ENDPOINTS)
        self.assertEqual(len(findings), 1)
        self.assertIn("without the `_total`", findings[0])

    def test_a_metric_relabel_is_not_followed(self):
        _, findings = gate.agent_route(
            agent(metric_relabel_configs=[{"action": "drop"}]), METRIC, ENDPOINTS
        )
        self.assertIn("metric_relabel_configs", findings[0])

    def test_a_relabel_other_than_replace_keep_or_drop_is_not_followed(self):
        relabels = [
            {"action": "labelmap", "regex": "x"},
            {"action": "replace", "source_labels": ["a"]},
            {"action": "DROP", "source_labels": ["b"]},
        ]
        targets, findings = gate.agent_route(agent(relabel_configs=relabels), METRIC, ENDPOINTS)
        self.assertEqual(targets, set())
        self.assertEqual(len(findings), 1)
        self.assertIn("action 'labelmap'", findings[0])

    def test_a_processor_on_the_scraped_counter_is_not_followed(self):
        cfg = agent()
        cfg["service"]["pipelines"]["metrics"]["processors"].append("transform/rename")
        cfg["service"]["pipelines"]["metrics/other"] = {
            "receivers": ["otlp"],
            "processors": ["filter/x"],
        }
        _, findings = gate.agent_route(cfg, METRIC, ENDPOINTS)
        self.assertEqual(len(findings), 1)
        self.assertIn("runs transform/rename", findings[0])


class TheCountersWayOut(unittest.TestCase):
    def test_a_counter_sent_only_to_debug_never_reaches_the_gateway(self):
        cfg = agent()
        cfg["service"]["pipelines"]["metrics"]["exporters"] = ["debug"]
        _, findings = gate.agent_route(cfg, METRIC, ENDPOINTS)
        self.assertEqual(
            findings,
            [
                f"the agent's metrics pipeline sends {METRIC} to debug, none of them an OTLP gRPC "
                f"exporter to the floor gateway"
            ],
        )

    def test_an_exporter_of_another_kind_at_the_gateways_address_does_not_reach_it(self):
        cfg = agent()
        cfg["exporters"]["otlp_http"] = {"endpoint": GATEWAY_ENDPOINT}
        cfg["service"]["pipelines"]["metrics"]["exporters"] = ["otlp_http"]
        self.assertEqual(
            gate.agent_route(cfg, METRIC, ENDPOINTS)[1],
            [
                f"the agent's metrics pipeline sends {METRIC} to otlp_http, none of them an OTLP "
                f"gRPC exporter to the floor gateway"
            ],
        )

    def test_the_deprecated_exporter_name_reaches_the_gateway(self):
        cfg = agent()
        cfg["exporters"]["otlp"] = cfg["exporters"].pop("otlp_grpc")
        for pipeline in ("metrics", "logs"):
            cfg["service"]["pipelines"][pipeline]["exporters"] = ["otlp"]
        self.assertEqual(gate.agent_route(cfg, METRIC, ENDPOINTS)[1], [])
        self.assertEqual(gate.agent_log_route(cfg, PAGE, [FALCO_LOG], ENDPOINTS), [])


class AFilter(unittest.TestCase):
    def spec(self, *conditions: str, **extra) -> dict:
        return {"error_mode": "ignore", "metrics": {"metric": list(conditions)}, **extra}

    def test_each_condition_shape_decides_the_counter(self):
        for condition, drops in (
            (f'name == "{METRIC}"', True),
            (f'name != "{METRIC}"', False),
            ('name == "other"', False),
            ('name != "other"', True),
        ):
            with self.subTest(condition=condition):
                self.assertIs(gate.filter_drops("filter/x", self.spec(condition), METRIC), drops)

    def test_any_matching_condition_drops(self):
        spec = self.spec('name == "other"', f'name == "{METRIC}"')
        self.assertIs(gate.filter_drops("filter/x", spec, METRIC), True)

    def test_a_condition_of_another_shape_is_not_evaluated(self):
        verdict = gate.filter_drops("filter/x", self.spec('IsMatch(name, "falco.*")'), METRIC)
        self.assertIn("does not evaluate", verdict)

    def test_a_filter_keyed_another_way_is_not_read(self):
        specs: tuple[dict[str, Any], ...] = (
            {"metrics": {"include": {"metric_names": [METRIC]}}},
            {"metrics": {"metric": [], "datapoint": ["x"]}},
            {"logs": {}},
        )
        for spec in specs:
            with self.subTest(spec=spec):
                self.assertIn("some way other", gate.filter_drops("filter/x", spec, METRIC))


class ATransform(unittest.TestCase):
    def test_datapoint_attributes_set_are_read(self):
        self.assertEqual(gate.transform_sets("transform/x", transform()), set(SETS))

    def test_another_context_is_not_read(self):
        spec = {"metric_statements": [{"context": "resource", "statements": []}]}
        self.assertIn("outside datapoint", gate.transform_sets("transform/x", spec))

    def test_a_group_that_is_not_a_mapping_is_not_read(self):
        spec = {"metric_statements": ['set(attributes["a"], "x")']}
        self.assertIn("outside datapoint", gate.transform_sets("transform/x", spec))

    def test_another_statement_is_not_followed(self):
        spec = {
            "metric_statements": [
                {"context": "datapoint", "statements": ['delete_key(attributes, "priority")']}
            ]
        }
        self.assertIn("does not follow", gate.transform_sets("transform/x", spec))

    def test_statements_for_another_signal_are_not_read(self):
        spec = {**transform(), "log_statements": []}
        self.assertIn("other than metrics", gate.transform_sets("transform/x", spec))


class TheGatewayRoute(unittest.TestCase):
    def route(self, cfg: dict) -> tuple:
        return gate.gateway_route(cfg, CONTRACT)

    def test_the_catalogs_two_routes_send_the_counter_to_its_own_exporter(self):
        route, findings = self.route(gateway())
        self.assertEqual(findings, [])
        self.assertEqual(route, gate.Route("awsemf/falco-rule-matches", frozenset(SETS)))

    def test_a_counter_every_route_drops_reaches_nothing(self):
        cfg = gateway()
        cfg["processors"]["filter/falco-rule-matches"]["metrics"]["metric"] = [
            f'name == "{METRIC}"'
        ]
        route, findings = self.route(cfg)
        self.assertIsNone(route)
        self.assertIn("reaches 0 awsemf exporter(s): none", findings[0])

    def test_a_counter_both_routes_pass_is_written_twice(self):
        cfg = gateway()
        cfg["processors"]["filter/except-falco-rule-matches"]["metrics"]["metric"] = []
        route, findings = self.route(cfg)
        self.assertIsNone(route)
        self.assertIn("reaches 2 awsemf exporter(s)", findings[0])
        self.assertIn("counts each match twice", findings[0])

    def test_a_processor_the_gate_does_not_know_is_reported_and_passed(self):
        cfg = gateway()
        pipeline = cfg["service"]["pipelines"]["metrics/falco-rule-matches"]
        pipeline["processors"].insert(0, "cumulativetodelta")
        pipeline["processors"].insert(0, "filter/broken")
        cfg["processors"]["filter/broken"] = {"metrics": {"metric": ["true"]}}
        route, findings = self.route(cfg)
        self.assertIsNotNone(route)
        self.assertEqual(len(findings), 2)
        self.assertIn("does not evaluate", findings[0])
        self.assertIn("cumulativetodelta is a processor", findings[1])

    def test_the_wrong_namespace_is_a_finding(self):
        cfg = gateway()
        cfg["exporters"]["awsemf/falco-rule-matches"]["namespace"] = "Other"
        _, findings = self.route(cfg)
        self.assertIn("writes to namespace 'Other'", findings[0])

    def test_metric_declarations_are_not_evaluated(self):
        cfg = gateway()
        cfg["exporters"]["awsemf/falco-rule-matches"]["metric_declarations"] = [{"x": 1}]
        _, findings = self.route(cfg)
        self.assertIn("metric_declarations", findings[0])

    def test_a_first_value_dropped_is_a_finding(self):
        cfg = gateway()
        del cfg["exporters"]["awsemf/falco-rule-matches"]["retain_initial_value_of_delta_metric"]
        _, findings = self.route(cfg)
        self.assertIn("retain_initial_value_of_delta_metric None", findings[0])

    def test_a_first_value_kept_where_the_contract_drops_it_is_a_finding(self):
        contract = gate.Contract(**{**CONTRACT.__dict__, "first_value_retained": False})
        _, findings = gate.gateway_route(gateway(), contract)
        self.assertIn("the contract says False", findings[0])

    def test_another_exporter_keeping_first_values_is_a_finding(self):
        cfg = gateway()
        cfg["exporters"]["awsemf"]["retain_initial_value_of_delta_metric"] = True
        cfg["exporters"]["awsemf/unused"] = None
        _, findings = self.route(cfg)
        self.assertEqual(len(findings), 1)
        self.assertIn("awsemf keeps first values too", findings[0])

    def test_a_transform_overwriting_a_falco_label_is_a_finding(self):
        cfg = gateway()
        statements = cfg["processors"]["transform/emf-dimensions"]["metric_statements"][0]
        statements["statements"].append('set(attributes["priority"], "9")')
        _, findings = self.route(cfg)
        self.assertIn("sets priority, overwriting", findings[0])

    def test_a_dimension_nothing_writes_is_a_finding(self):
        cfg = gateway()
        cfg["processors"]["transform/emf-dimensions"] = {"metric_statements": []}
        _, findings = self.route(cfg)
        self.assertIn("without ClusterName", findings[0])


class FalcosOutput(unittest.TestCase):
    def test_the_catalogs_falco_writes_json_to_stdout_from_its_container(self):
        self.assertEqual(
            gate.falco_output(FALCO_CONFIG, falco_docs(), PAGE, "falco"), ([FALCO_LOG], [])
        )

    def test_json_output_off_or_unset_is_a_finding(self):
        for value in (False, None):
            with self.subTest(value=value):
                config = {**FALCO_CONFIG, "json_output": value}
                _, findings = gate.falco_output(config, falco_docs(), PAGE, "falco")
                self.assertEqual(len(findings), 1)
                self.assertIn(f"Falco's json_output is {value!r}", findings[0])

    def test_stdout_output_off_unset_or_misshapen_is_a_finding(self):
        for value in ({"enabled": False}, {}, None, True):
            with self.subTest(value=value):
                config = {**FALCO_CONFIG, "stdout_output": value}
                _, findings = gate.falco_output(config, falco_docs(), PAGE, "falco")
                self.assertEqual(len(findings), 1)
                self.assertIn("stdout_output is not enabled", findings[0])

    def test_no_daemonset_container_by_that_name_is_a_finding(self):
        paths, findings = gate.falco_output(
            FALCO_CONFIG, falco_docs(container="falco-driver"), PAGE, "falco"
        )
        self.assertEqual(paths, [])
        self.assertIn("runs no DaemonSet container named 'falco'", findings[0])

    def test_a_deployment_running_the_container_is_not_read(self):
        paths, findings = gate.falco_output(
            FALCO_CONFIG, falco_docs(kind="Deployment"), PAGE, "falco"
        )
        self.assertEqual(paths, [])
        self.assertEqual(len(findings), 1)

    def test_a_floor_above_a_priority_the_page_reads_is_a_finding(self):
        config = {**FALCO_CONFIG, "priority": "alert"}
        _, findings = gate.falco_output(config, falco_docs(), PAGE, "falco")
        self.assertEqual(
            findings,
            [
                "Falco's priority floor is 'alert', so it writes no Critical event for the page to read"
            ],
        )

    def test_falco_with_no_floor_set_loads_every_rule(self):
        config = {k: v for k, v in FALCO_CONFIG.items() if k != "priority"}
        self.assertEqual(gate.falco_output(config, falco_docs(), PAGE, "falco")[1], [])

    def test_a_priority_falco_does_not_write_is_a_finding(self):
        page = dataclasses.replace(PAGE, priorities=("Urgent",))
        _, findings = gate.falco_output(FALCO_CONFIG, falco_docs(), page, "falco")
        self.assertEqual(findings, ["the page reads priority 'Urgent', which Falco does not write"])

    def test_the_log_path_names_the_destination_namespace(self):
        paths, _ = gate.falco_output(FALCO_CONFIG, falco_docs(), PAGE, "security")
        self.assertEqual(paths, [FALCO_LOG.replace("/falco_", "/security_")])


class TheGatewayEndpoints(unittest.TestCase):
    def endpoints(
        self, *services: dict, cfg: dict | None = None, client: str = "otel-agent"
    ) -> set[str]:
        return gate.gateway_endpoints(
            cfg or gateway(), gateway_docs(*services), "monitoring", client
        )

    def test_each_service_in_front_of_the_grpc_receiver_answers_by_every_qualified_name(self):
        self.assertEqual(
            ENDPOINTS,
            {
                "otel-gateway.monitoring:4317",
                "otel-gateway.monitoring.svc:4317",
                "otel-gateway.monitoring.svc.cluster.local:4317",
            },
        )

    def test_a_pod_in_the_services_own_namespace_also_reaches_it_by_its_bare_name(self):
        self.assertEqual(self.endpoints(client="monitoring") - ENDPOINTS, {"otel-gateway:4317"})

    def test_a_headless_service_is_reached_at_the_port_its_target_names(self):
        headless = service("peers", {"port": 80, "targetPort": "otlp"}, clusterIP="None")
        endpoints = self.endpoints(headless)
        self.assertIn("peers.monitoring.svc:4317", endpoints)
        self.assertNotIn("peers.monitoring.svc:80", endpoints)

    def test_a_receiver_bound_to_loopback_is_no_way_in(self):
        for bind in ("localhost:4317", "127.0.0.1:4317", "127.1.2.3:4317", "[::1]:4317"):
            with self.subTest(bind=bind):
                cfg = gateway()
                cfg["receivers"]["otlp"]["protocols"]["grpc"]["endpoint"] = bind
                self.assertEqual(self.endpoints(cfg=cfg), set())

    def test_a_grpc_receiver_naming_no_endpoint_binds_loopback(self):
        unset: tuple[dict | None, ...] = (None, {})
        for grpc in unset:
            with self.subTest(grpc=grpc):
                cfg = gateway()
                cfg["receivers"]["otlp"]["protocols"]["grpc"] = grpc
                self.assertEqual(self.endpoints(cfg=cfg), set())

    def test_a_receiver_bound_to_every_address_is_a_way_in(self):
        cfg = gateway()
        cfg["receivers"]["otlp"]["protocols"]["grpc"]["endpoint"] = "0.0.0.0:4317"
        self.assertEqual(self.endpoints(cfg=cfg), ENDPOINTS)

    def test_a_service_selecting_other_pods_is_no_way_in(self):
        port = {"port": 4317, "targetPort": 4317}
        self.assertEqual(self.endpoints(service("other", port, {"app": "other"})), set())

    def test_a_service_without_a_selector_is_no_way_in(self):
        self.assertEqual(self.endpoints(service("bare", {"port": 4317}, {})), set())

    def test_a_named_target_port_is_read_from_the_pod(self):
        endpoints = self.endpoints(service("named", {"port": 80, "targetPort": "otlp"}))
        self.assertIn("named.monitoring.svc:80", endpoints)

    def test_a_port_without_a_target_lands_on_its_own_number(self):
        self.assertIn("plain.monitoring.svc:4317", self.endpoints(service("plain", {"port": 4317})))

    def test_a_port_landing_elsewhere_is_no_way_in(self):
        self.assertEqual(self.endpoints(service("x", {"port": 4317, "targetPort": 9999})), set())

    def test_a_receiver_other_than_otlp_is_no_way_in(self):
        cfg = gateway()
        cfg["receivers"] = {"jaeger": {"protocols": {"grpc": {"endpoint": "0.0.0.0:4317"}}}}
        self.assertEqual(self.endpoints(cfg=cfg), set())

    def test_a_gateway_without_a_grpc_receiver_has_no_way_in(self):
        cfg = gateway()
        del cfg["receivers"]["otlp"]["protocols"]["grpc"]
        self.assertEqual(self.endpoints(cfg=cfg), set())


class TheAgentLogRoute(unittest.TestCase):
    def route(self, cfg: dict, page: Any = PAGE) -> list[str]:
        return gate.agent_log_route(cfg, page, [FALCO_LOG], ENDPOINTS)

    def with_receiver(self, **overrides) -> dict:
        cfg = agent()
        cfg["receivers"]["file_log"] = file_log(**overrides)
        return cfg

    def test_the_catalogs_file_log_reads_falcos_log_with_its_container_name(self):
        self.assertEqual(self.route(agent()), [])

    def test_the_receivers_deprecated_name_is_followed(self):
        cfg = agent()
        cfg["receivers"]["filelog"] = cfg["receivers"].pop("file_log")
        cfg["service"]["pipelines"]["logs"]["receivers"] = ["filelog"]
        self.assertEqual(self.route(cfg), [])

    def test_no_file_log_receiver_cannot_be_followed(self):
        cfg = agent()
        del cfg["receivers"]["file_log"]
        self.assertIn("declares 0 file log receiver(s)", self.route(cfg)[0])

    def test_two_file_log_receivers_cannot_be_followed(self):
        cfg = agent()
        cfg["receivers"]["file_log/other"] = file_log()
        self.assertIn("declares 2 file log receiver(s)", self.route(cfg)[0])

    def test_an_include_that_misses_falcos_log_is_a_finding(self):
        cfg = self.with_receiver(include=["/var/log/pods/kube-system_*/*/*.log"])
        self.assertEqual(
            self.route(cfg),
            [
                f"receiver file_log includes no glob matching {FALCO_LOG}, so it never reads Falco's log"
            ],
        )

    def test_an_exclude_that_takes_falcos_log_is_a_finding(self):
        cfg = self.with_receiver(exclude=["/var/log/pods/falco_*/*/*.log"])
        self.assertIn("excludes", self.route(cfg)[0])
        self.assertIn("'/var/log/pods/falco_*/*/*.log'", self.route(cfg)[0])

    def test_a_glob_across_directories_is_matched_as_the_receiver_does(self):
        self.assertEqual(self.route(self.with_receiver(include=["/var/log/pods/**/*.log"])), [])

    def test_a_glob_with_alternation_is_not_evaluated(self):
        cfg = self.with_receiver(include=["/var/log/pods/{falco,kube-system}_*/*/*.log"])
        self.assertIn("alternation this gate does not evaluate", self.route(cfg)[0])

    def test_a_record_without_its_path_is_a_finding(self):
        cfg = self.with_receiver(include_file_path=False)
        self.assertIn("does not set include_file_path", self.route(cfg)[0])

    def test_an_operator_besides_the_container_parser_is_not_followed(self):
        operators = [{"type": "container"}, {"type": "json_parser"}, "move"]
        findings = self.route(self.with_receiver(operators=operators))
        self.assertEqual(len(findings), 1)
        self.assertIn("runs 'json_parser', 'move', which this gate does not follow", findings[0])

    def test_no_container_operator_is_a_finding(self):
        findings = self.route(self.with_receiver(operators=[]))
        self.assertEqual(
            findings,
            ["receiver file_log runs 0 container operator(s), and one sets k8s.container.name"],
        )

    def test_two_container_operators_are_a_finding(self):
        findings = self.route(self.with_receiver(operators=[{"type": "container"}] * 2))
        self.assertIn("runs 2 container operator(s)", findings[0])

    def test_a_container_operator_without_path_metadata_is_a_finding(self):
        operators = [{"type": "container", "add_metadata_from_filepath": False}]
        findings = self.route(self.with_receiver(operators=operators))
        self.assertIn("add_metadata_from_filepath off", findings[0])

    def test_a_page_selecting_on_another_attribute_is_a_finding(self):
        page = dataclasses.replace(PAGE, container_attribute="container.name")
        self.assertIn("the page selects on container.name", self.route(agent(), page)[0])

    def test_a_receiver_in_no_logs_pipeline_is_a_finding(self):
        cfg = agent()
        del cfg["service"]["pipelines"]["logs"]
        self.assertEqual(
            self.route(cfg),
            ["no logs pipeline takes receiver file_log, so no record leaves the node"],
        )

    def test_a_processor_on_the_records_is_not_followed(self):
        cfg = agent()
        cfg["service"]["pipelines"]["logs"]["processors"] = ["k8sattributes", "transform/x"]
        self.assertEqual(
            self.route(cfg),
            [
                "the agent's logs pipeline runs transform/x on Falco's records, which this gate "
                "does not follow"
            ],
        )


class TheRecordsWayOut(unittest.TestCase):
    def test_records_sent_only_to_debug_never_reach_the_gateway(self):
        cfg = agent()
        cfg["service"]["pipelines"]["logs"]["exporters"] = ["debug"]
        self.assertEqual(
            gate.agent_log_route(cfg, PAGE, [FALCO_LOG], ENDPOINTS),
            [
                "the agent's logs pipeline sends Falco's records to debug, none of them an OTLP "
                "gRPC exporter to the floor gateway"
            ],
        )

    def test_an_exporter_to_another_endpoint_does_not_reach_the_gateway(self):
        cfg = agent()
        cfg["exporters"]["otlp_grpc"]["endpoint"] = "otel-gateway.elsewhere:4317"
        findings = gate.agent_log_route(cfg, PAGE, [FALCO_LOG], ENDPOINTS)
        self.assertIn("sends Falco's records to otlp_grpc, none of them", findings[0])

    def test_a_pipeline_without_the_receiver_is_not_on_the_route(self):
        cfg = agent()
        cfg["service"]["pipelines"]["logs/self"] = {"receivers": ["otlp"], "exporters": ["debug"]}
        self.assertEqual(gate.agent_log_route(cfg, PAGE, [FALCO_LOG], ENDPOINTS), [])


class TheGatewayLogRoute(unittest.TestCase):
    def test_the_catalogs_logs_pipeline_writes_records_where_the_page_reads(self):
        self.assertEqual(gate.gateway_log_route(gateway(), PAGE), ("awscloudwatchlogs", []))

    def test_another_group_is_a_finding(self):
        cfg = gateway()
        cfg["exporters"]["awscloudwatchlogs"]["log_group_name"] = "/aws/otel/x/logs"
        _, findings = gate.gateway_log_route(cfg, PAGE)
        self.assertEqual(
            findings,
            [
                "awscloudwatchlogs writes to the log group '/aws/otel/x/logs', and the page reads "
                "'/aws/otel/<cluster>/logs', which the gateway writes as "
                "'/aws/otel/${env:CLUSTER_NAME}/logs'"
            ],
        )

    def test_raw_records_are_a_finding(self):
        cfg = gateway()
        cfg["exporters"]["awscloudwatchlogs"]["raw_log"] = True
        _, findings = gate.gateway_log_route(cfg, PAGE)
        self.assertIn("has raw_log True, and the contract says False", findings[0])

    def test_records_reaching_no_exporter_are_a_finding(self):
        cfg = gateway()
        cfg["service"]["pipelines"]["logs"]["exporters"] = ["debug"]
        exporter, findings = gate.gateway_log_route(cfg, PAGE)
        self.assertEqual(exporter, "")
        self.assertIn("reach 0 CloudWatch Logs exporter(s): none", findings[0])

    def test_records_reaching_two_exporters_are_a_finding(self):
        cfg = gateway()
        cfg["service"]["pipelines"]["logs/copy"] = {
            "receivers": ["otlp"],
            "exporters": ["awscloudwatchlogs/copy"],
        }
        exporter, findings = gate.gateway_log_route(cfg, PAGE)
        self.assertEqual(exporter, "")
        self.assertIn("reach 2 CloudWatch Logs exporter(s)", findings[0])

    def test_a_logs_pipeline_without_otlp_is_not_on_the_route(self):
        cfg = gateway()
        cfg["service"]["pipelines"]["logs/self"] = {
            "receivers": ["file_log"],
            "processors": ["transform/x"],
            "exporters": ["awscloudwatchlogs/self"],
        }
        self.assertEqual(gate.gateway_log_route(cfg, PAGE), ("awscloudwatchlogs", []))

    def test_a_processor_on_a_record_is_not_followed(self):
        cfg = gateway()
        cfg["service"]["pipelines"]["logs"]["processors"].insert(1, "filter/x")
        _, findings = gate.gateway_log_route(cfg, PAGE)
        self.assertEqual(
            findings,
            ["pipeline logs: filter/x is a processor this gate does not follow on a record"],
        )


class LoadedRules(unittest.TestCase):
    TEXT = yaml.safe_dump(
        [
            {"list": "shells", "items": ["sh"]},
            {"rule": "A", "priority": "CRITICAL", "tags": ["host", "T1"]},
            {"rule": "B", "priority": "INFO", "tags": ["x"]},
            {"rule": "C", "priority": "DEBUG", "tags": ["y"]},
            {"rule": "D", "priority": "WARNING"},
            {"rule": "E", "priority": "ERROR", "enabled": False},
            "not a rule",
        ]
    )
    MORE = yaml.safe_dump(
        [
            {"rule": "A", "append": True, "tags": ["mitre"]},
            {"rule": "D", "enabled": True},
            {"rule": "F", "tags": ["no-priority"]},
        ]
    )

    def test_rules_at_or_above_the_floor_load_with_their_tags_merged(self):
        rules = gate.loaded_rules([self.TEXT, self.MORE, ""], "info")
        self.assertEqual(sorted(rules), ["A", "B", "D"])
        self.assertEqual(rules["A"], gate.Rule(2, frozenset({"host", "T1", "mitre"})))
        self.assertEqual(rules["D"].tags, frozenset())

    def test_a_rule_disabled_last_does_not_load(self):
        disable = yaml.safe_dump([{"rule": "A", "enabled": False}])
        self.assertNotIn("A", gate.loaded_rules([self.TEXT, disable], "info"))


class RuleTexts(unittest.TestCase):
    def test_only_files_falco_reads_are_returned(self):
        falco = {"priority": "notice", "rules_files": ["/etc/falco/a.yaml"]}
        falcoctl = {"artifact": {"install": {"refs": ["rules:4", "plugin:1"]}}}
        contents = {"rules:4": {"a.yaml": "A", "b.yaml": "B"}, "plugin:1": None}
        with mock.patch.object(gate.rulesets, "rulesfile", side_effect=contents.get):
            self.assertEqual(gate.rule_texts(falco, falcoctl, "production"), ["A"])

    def test_a_render_with_no_refs_reads_nothing(self):
        self.assertEqual(gate.rule_texts({"rules_files": ["/etc/falco"]}, {}, "dev"), [])


class TheDimensionCount(unittest.TestCase):
    def test_each_distinct_key_counts_once(self):
        rule = gate.Rule(2, frozenset({"host", "T1"}))
        # rule_name, priority, source, tag_host, tag_T1, namespace, pod, ClusterName, OTelLib
        self.assertEqual(gate.dimensions(rule, ["namespace", "pod"], ["ClusterName", "pod"]), 9)


class RenderUnit(unittest.TestCase):
    UNIT = SimpleNamespace(path="addons/x")

    def test_a_render_that_carries_a_config_returns_it_with_its_objects(self):
        cm = {"kind": "ConfigMap", "data": {"relay": "receivers: {}\n"}}
        svc = {"kind": "Service", "metadata": {"name": "s"}}
        rendered = (True, "rendered", yaml.safe_dump_all([cm, None, svc]))
        with mock.patch.object(gate.ra, "template", return_value=rendered):
            self.assertEqual(gate.render_unit(self.UNIT, "dev"), ({"receivers": {}}, [cm, svc]))

    def test_a_render_that_fails_cannot_run(self):
        with (
            mock.patch.object(gate.ra, "template", return_value=(False, "boom", "")),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as caught,
        ):
            gate.render_unit(self.UNIT, "dev")
        self.assertEqual(caught.exception.code, 2)

    def test_a_render_without_a_config_cannot_run(self):
        with (
            mock.patch.object(gate.ra, "template", return_value=(True, "ok", "kind: Service\n")),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as caught,
        ):
            gate.render_unit(self.UNIT, "dev")
        self.assertEqual(caught.exception.code, 2)


class TheGateRunWhole(unittest.TestCase):
    """main() against stand-ins for every render and rule-set read."""

    RULES = yaml.safe_dump(
        [
            {"rule": "Narrow", "priority": "CRITICAL", "tags": ["host"]},
            {"rule": "Wide", "priority": "WARNING", "tags": ["a", "b", "c"]},
        ]
    )

    def setUp(self):
        self.failures: list[str] = []
        self.configs = {"agent": agent(), "gateway": gateway()}
        self.texts = [self.RULES]
        self.falco = copy.deepcopy(FALCO_CONFIG)
        self.falco_docs = falco_docs()
        units = [
            SimpleNamespace(path=gate.AGENT, name="agent", namespace="otel-agent"),
            SimpleNamespace(path=gate.GATEWAY, name="gateway", namespace="monitoring"),
            SimpleNamespace(path=gate.FALCO, name="falco", namespace="falco"),
        ]
        self.units = units
        self.enterContext(mock.patch.object(gate.gatelib, "require"))
        self.enterContext(
            mock.patch.object(gate.gatelib, "chart_archive_or_exit", return_value="chart.tgz")
        )
        self.enterContext(
            mock.patch.object(gate.rulesets, "chart_pin", return_value=("repo", "falco", "1"))
        )
        self.enterContext(
            mock.patch.object(gate.rulesets, "environments", return_value=["dev", "hub", "prod"])
        )
        self.enterContext(mock.patch.object(gate.rulesets, "failures", self.failures))
        self.enterContext(mock.patch.object(gate.ra, "ENVIRONMENTS", ["dev", "prod"]))
        self.enterContext(mock.patch.object(gate.ra, "discover", side_effect=lambda: self.units))
        self.gateway_docs = gateway_docs()
        self.enterContext(mock.patch.object(gate, "render_unit", side_effect=self.render))
        self.enterContext(
            mock.patch.object(gate.rulesets, "manifest", side_effect=self.render_falco)
        )
        self.enterContext(
            mock.patch.object(gate, "rule_texts", side_effect=lambda falco, ctl, env: self.texts)
        )

    def render(self, unit, env):
        docs = self.gateway_docs if unit.name == "gateway" else []
        return copy.deepcopy(self.configs[unit.name]), copy.deepcopy(docs)

    def render_falco(self, archive, env):
        configs = {"falco.yaml": yaml.safe_dump(self.falco), "falcoctl.yaml": "artifact: {}\n"}
        return [{"kind": "ConfigMap", "data": configs}, *copy.deepcopy(self.falco_docs)]

    def run_gate(self) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = gate.main()
        return code, out.getvalue()

    def test_a_clean_route_passes_and_names_the_widest_series(self):
        code, out = self.run_gate()
        self.assertEqual(code, 0, out)
        self.assertIn(
            "in dev, prod Falco's JSON events reach awscloudwatchlogs in /aws/otel/<cluster>/logs, "
            "each carrying k8s.container.name=falco, and falcosecurity_falco_rules_matches_total "
            "reaches",
            out,
        )
        # Wide: rule_name, priority, source, three tags, namespace, pod, node,
        # the four attributes the transform sets, OTelLib.
        self.assertIn("at most 14 of 30 dimensions ('Wide' in prod)", out)

    def test_an_unreadable_contract_fails(self):
        with mock.patch.object(gate, "load_contract", return_value="contract.json is broken"):
            code, out = self.run_gate()
        self.assertEqual((code, out), (1, "FAIL  contract.json is broken\n"))

    def test_a_ticket_that_does_not_back_the_page_fails_once(self):
        contract = dataclasses.replace(CONTRACT, priorities=("0", "1"))
        with mock.patch.object(gate, "load_contract", return_value=contract):
            code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertEqual(
            out.count(
                "FAIL  the page reads Critical events and the ticket does not read priority 2"
            ),
            1,
        )

    def test_an_unreadable_page_contract_fails(self):
        with mock.patch.object(gate, "load_page_contract", return_value="page.json is broken"):
            code, out = self.run_gate()
        self.assertEqual((code, out), (1, "FAIL  page.json is broken\n"))

    def test_a_catalog_without_the_floor_gateway_fails(self):
        self.units = self.units[:1]
        code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn(f"renders {gate.GATEWAY}", out)

    def test_a_catalog_without_falco_fails(self):
        self.units = self.units[:2]
        code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn(f"renders {gate.FALCO}, so Falco's detections have no route", out)

    def test_findings_on_the_page_route_fail_with_their_environment(self):
        self.falco["json_output"] = False
        self.configs["agent"]["receivers"]["file_log"]["include_file_path"] = False
        self.configs["gateway"]["exporters"]["awscloudwatchlogs"]["raw_log"] = True
        code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("FAIL  dev: Falco's json_output is False", out)
        self.assertIn("FAIL  prod: receiver file_log does not set include_file_path", out)
        self.assertIn("FAIL  prod: awscloudwatchlogs has raw_log True", out)

    def test_a_gateway_with_no_way_in_fails(self):
        self.gateway_docs = gateway_docs(service("x", {"port": 4317}, {"app": "other"}))
        code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn(
            "FAIL  dev: the floor gateway renders no Service that reaches its OTLP gRPC receiver",
            out,
        )
        self.assertIn(
            "FAIL  prod: the agent's logs pipeline sends Falco's records to otlp_grpc", out
        )

    def test_falco_with_no_floor_set_counts_every_rule(self):
        del self.falco["priority"]
        code, out = self.run_gate()
        self.assertEqual(code, 0, out)
        self.assertIn("('Wide' in ", out)

    def test_an_agent_naming_the_gateway_by_its_bare_name_fails(self):
        self.configs["agent"]["exporters"]["otlp_grpc"]["endpoint"] = "otel-gateway:4317"
        code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn(
            "FAIL  dev: the agent's logs pipeline sends Falco's records to otlp_grpc, none of "
            "them an OTLP gRPC exporter to the floor gateway",
            out,
        )

    def test_falco_running_no_container_by_the_pages_name_fails(self):
        self.falco_docs = falco_docs(container="falco-driver")
        code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("FAIL  dev: Falco's render runs no DaemonSet container named 'falco'", out)

    def test_no_shared_environment_fails(self):
        with mock.patch.object(gate.rulesets, "environments", return_value=["other"]):
            code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("no environment the floor gateway does", out)

    def test_findings_on_either_side_fail_with_their_environment(self):
        self.configs["agent"]["receivers"]["prometheus"]["trim_metric_suffixes"] = True
        del self.configs["gateway"]["exporters"]["awsemf/falco-rule-matches"][
            "retain_initial_value_of_delta_metric"
        ]
        code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("FAIL  dev: receiver prometheus trims", out)
        self.assertIn("FAIL  prod: awsemf/falco-rule-matches has retain", out)

    def test_a_counter_that_reaches_no_exporter_counts_no_rules(self):
        self.configs["gateway"]["service"]["pipelines"]["metrics/falco-rule-matches"][
            "exporters"
        ] = []
        with mock.patch.object(gate, "rule_texts") as texts:
            code, out = self.run_gate()
        texts.assert_not_called()
        self.assertEqual(code, 1)
        self.assertIn("reaches 0 awsemf exporter(s)", out)

    def test_falco_loading_no_rule_fails(self):
        self.texts = []
        code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("Falco loads no rule", out)

    def test_a_rule_past_the_dimension_limit_fails(self):
        self.texts = [
            yaml.safe_dump(
                [{"rule": "Many", "priority": "CRITICAL", "tags": [f"t{i}" for i in range(20)]}]
            )
        ]
        code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("rule 'Many' carries 31 dimensions, more than the 30", out)

    def test_a_rule_set_the_other_gate_could_not_read_fails(self):
        self.failures.append("ref 'rules:9' does not resolve")
        code, out = self.run_gate()
        self.assertEqual(code, 1)
        self.assertIn("FAIL  rule sets: ref 'rules:9' does not resolve", out)


if __name__ == "__main__":
    unittest.main()
