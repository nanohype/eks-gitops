#!/usr/bin/env python3
"""Floor-alarm gate — Falco's detections reach CloudWatch the way landing-zone's
floor-tier page and ticket read them.

WHY
    A Falco detection at Critical or above pages on the full tier through a
    Grafana rule. A floor cluster evaluates no Grafana rules, so landing-zone
    pages from Falco's event records in CloudWatch Logs instead
    (contracts/falco-floor-page.json), and backs the page with a ticket from an
    alarm that reads Falco's rule-match counter where this catalog's floor
    gateway writes it (contracts/falco-floor-alarm.json). Every way either one
    breaks here is silent.

    The page's metric filter finds Falco's records by the container name on
    each record's resource, and finds the priority in the record's body. A
    record written to another group, written raw, or without the container
    name, and an event Falco writes as anything but a JSON line on its stdout,
    is one the filter never matches.

    The ticket's alarm never sees a counter written under another name or into
    another namespace, without a dimension the alarm selects on, with more
    dimensions than CloudWatch extracts, or with a new series' first value
    dropped. The last of those is awsemf's default. It writes a counter as the
    difference from the last value it saw for the series, so a series' first
    point is only a baseline and is not written. Falco writes a rule's counter
    only once the rule has matched (userspace/falco/falco_metrics.cpp at
    0.45.2), so for this counter the first point is the first detection.

WHAT IS FOLLOWED
    Both routes, in every environment both the floor gateway and Falco render
    for. The records the page reads:

    * Falco: json_output and stdout_output on, each off unless set
      (userspace/falco/configuration.cpp at 0.45.2), a priority floor that
      admits every priority the page reads, and a DaemonSet container under the
      name the page selects on;
    * the node agent's one file log receiver: that it reads the path the
      kubelet writes that container's log at, puts the path on each record,
      and parses the record with one container operator, which sets
      k8s.container.name on the resource from the path
      (pkg/stanza/operator/parser/container/parser.go at collector-contrib
      v0.166.0); then, on the record's way out, no processor but
      memory_limiter, batch and k8s_attributes, which writes back the name a
      record already carries (addContainerAttributes in
      processor/k8sattributesprocessor/processor.go); and on every logs
      pipeline that takes the receiver, an OTLP gRPC exporter to the floor
      gateway;
    * the floor gateway's logs pipelines that receive OTLP, under the same
      three processors, and the one awscloudwatchlogs exporter they reach: the
      contract's group, with <cluster> written as CLUSTER_NAME, and raw_log as
      the contract says. With raw_log off the exporter writes each record as
      JSON, its body and its resource under their own keys (logToCWLog in
      exporter/awscloudwatchlogsexporter/exporter.go), and since no operator
      but the container parser touches a record, its body is Falco's JSON line
      as a string: the contract's json-string bodyEncoding.

    The counter the ticket reads:

    * the node agent's Falco scrape: the labels its relabel rules add to each
      series, that no metric relabel rewrites one, that the processors on its
      way out leave datapoint attributes alone, that the receiver keeps the
      `_total` suffix the contract's name carries, and that every metrics
      pipeline taking the scrape has an OTLP gRPC exporter to the floor gateway;
    * the floor gateway's metrics pipelines that receive OTLP: which ones pass
      the counter, judged by their filter processors, and the awsemf exporter
      it reaches, exactly one;
    * that exporter: the contract's namespace, no metric_declarations, and the
      first value kept as the contract says. Every other awsemf exporter keeps
      the default, because there a first value kept writes a counter's whole
      total as one difference after each gateway restart, and after each gap
      of five minutes or more in a series;
    * the dimensions: each one the contract selects on is a label Falco writes
      on the counter or one a transform in the counter's pipeline sets, and the
      series of every rule Falco loads carries no more than the contract's
      maximum: Falco's labels, one per tag of the rule, the scrape's relabel
      targets, what the transforms set, and OTelLib, which awsemf adds for the
      receiver's instrumentation scope.

    The two contracts read the same detections. The page reads a priority by
    its name in Falco's event, and the ticket by the counter's `priority`
    label, which Falco writes as the priority's number
    (userspace/falco/falco_metrics.cpp; the numbering is
    userspace/engine/falco_common.h's at 0.45.2, Emergency 0 to Debug 7). A
    ticket that backs the page reads the same priorities, no fewer and no
    more, so the gate holds the ticket's numbers to the page's names.

    An agent's exporter reaches the floor gateway when its endpoint names a
    Service the gateway's render creates, by a name a pod in the agent's
    namespace resolves, at a port that lands on an OTLP gRPC receiver the
    gateway does not bind to loopback. Such a Service counts only when its
    selector picks the gateway's own pods, and a headless one is reached at the
    port its target names, since its name resolves to the pods themselves.

WHAT IT DOES NOT READ
    A file log operator other than the container parser, a glob with
    alternation, and a processor on a record's way other than those three are
    each reported rather than guessed at. So are a filter condition other than
    `name == "<metric>"` or `name != "<metric>"`, a transform statement other
    than `set(attributes["<key>"], ...)` at datapoint context, any other
    processor on the counter's way, and any relabel other than a replace, keep
    or drop. An exporter's endpoint is read as host:port, and a connector is
    not followed into the pipelines it feeds, so an endpoint written with a
    scheme and a route through a connector are reported too; neither end's TLS
    settings are read. CloudWatch, the filter and the alarms themselves are the
    contracts' other half, held in landing-zone.

EXIT STATUS
    0 both routes hold; 1 a finding; 2 a chart, a render or a rule-set read
    did not complete.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import pathlib
import re
import sys
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import ModuleType
from typing import Any

import gatelib
import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "contracts" / "falco-floor-alarm.json"
PAGE_CONTRACT = ROOT / "contracts" / "falco-floor-page.json"
AGENT = "addons/observability/otel-agent"
GATEWAY = "addons/observability/otel-gateway-floor"
FALCO = "addons/security/falco"
FALCO_JOB = "falco"

# What Falco 0.45.2 writes on every series of the counter, besides one
# tag_<tag>="true" for each tag of the rule: the const_labels map built only
# `if(count > 0)` in userspace/falco/falco_metrics.cpp.
FALCO_LABELS = frozenset({"rule_name", "priority", "source"})
TAG_LABEL = "tag_{}"
# awsemf adds the instrumentation scope's name as a dimension under this key
# (createLabels in exporter/awsemfexporter/datapoint.go), and the Prometheus
# receiver names its scope, so every scraped series carries it.
OTEL_LIB = "OTelLib"

# Processors that touch neither a metric's name nor its datapoint attributes.
# k8s_attributes and resource work on resource attributes, which the
# exporters here leave out of the dimensions.
INERT = frozenset(
    {"memory_limiter", "batch", "k8s_attributes", "k8sattributes", "resource", "resourcedetection"}
)
FILTER_CONDITION = re.compile(r'^name\s*(==|!=)\s*"([^"]*)"$')
SET_ATTRIBUTE = re.compile(r'^set\(\s*attributes\["([^"]+)"\]\s*,')
RELABEL_KEEPS_LABELS = frozenset({"keep", "drop"})

# How the page's contract writes the cluster's name in the log group, and how the
# floor gateway writes it: CLUSTER_NAME, which its ApplicationSet sets per cluster.
CLUSTER = "<cluster>"
CLUSTER_ENV = "${env:CLUSTER_NAME}"
# The file log receiver as collector-contrib v0.166.0 registers it, and its
# deprecated name (receiver/filelogreceiver/metadata.yaml).
LOG_RECEIVERS = frozenset({"file_log", "filelog"})
# The one operator the file log receiver may run, and the resource attribute it
# sets to the container's name, from the log's path (parseLogPathInto in
# pkg/stanza/operator/parser/container/parser.go).
CONTAINER_OPERATOR = "container"
CONTAINER_ATTRIBUTE = "k8s.container.name"
# The processors that leave a log record's body and its container name alone.
# k8s_attributes looks a record's container up by the name it carries and
# writes that same name back.
LOG_INERT = frozenset({"memory_limiter", "batch", "k8s_attributes", "k8sattributes"})
# Where the kubelet writes the log of a DaemonSet pod's container: the pod is
# the DaemonSet's name and a five-character suffix, and the file its restart
# count. The suffix and the uid stand in for any.
POD_LOG = "/var/log/pods/{namespace}_{daemonset}-abcde_{uid}/{container}/0.log"
POD_UID = "00000000-0000-0000-0000-000000000000"
# The OTLP gRPC exporter as collector v0.166.0 registers it, and its deprecated
# name (exporter/otlpexporter/metadata.yaml in the core collector).
OTLP_EXPORTERS = frozenset({"otlp_grpc", "otlp"})
# Every name a pod resolves a Service by from any namespace, through the search
# path in its resolv.conf; one in the Service's own namespace also resolves the
# bare name, SERVICE_HOST_LOCAL.
SERVICE_HOSTS = (
    "{name}.{namespace}",
    "{name}.{namespace}.svc",
    "{name}.{namespace}.svc.cluster.local",
)
SERVICE_HOST_LOCAL = "{name}"
# The OTLP receiver's gRPC bind when its config names none (newDefaultProtocols
# in receiver/otlpreceiver/generated_config.go in the core collector at
# v0.166.0), which answers only its own pod.
GRPC_DEFAULT = "localhost:4317"
WORKLOADS = frozenset({"Deployment", "StatefulSet", "DaemonSet"})
# Falco's priority floor when its config sets none: configuration.cpp at 0.45.2
# reads `priority` with this default, so every rule loads.
FALCO_DEFAULT_FLOOR = "debug"
# The one body the page's filter reads: Falco's JSON line, carried as a string
# in the record the exporter writes, which CloudWatch decodes before matching.
BODY_ENCODINGS = frozenset({"json-string"})


def _load(name: str, file: str) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, pathlib.Path(__file__).with_name(file))
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


ra = _load("render_addons", "render-addons.py")
rulesets = _load("check_falco_rule_floor", "check-falco-rule-floor.py")


@dataclass(frozen=True)
class Contract:
    namespace: str
    metric: str
    dimensions: tuple[str, ...]
    priorities: tuple[str, ...]
    first_value_retained: bool
    max_dimensions: int


def load_contract(path: pathlib.Path = CONTRACT) -> Contract | str:
    """The contract, or why it cannot be read as one."""
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        return f"{path.name} cannot be read: {type(exc).__name__}: {exc}"
    try:
        contract = Contract(
            namespace=str(raw["namespace"]),
            metric=str(raw["metric"]),
            dimensions=tuple(str(d) for d in listed(raw["dimensions"])),
            priorities=tuple(str(p) for p in listed(raw["priorities"])),
            first_value_retained=raw["firstValueRetained"],
            max_dimensions=raw["maxDimensions"],
        )
    except (KeyError, TypeError) as exc:
        return f"{path.name} lacks or misshapes a field the gate reads: {exc}"
    if not isinstance(contract.first_value_retained, bool) or not isinstance(
        contract.max_dimensions, int
    ):
        return f"{path.name}: firstValueRetained must be a boolean and maxDimensions a number"
    return contract


@dataclass(frozen=True)
class PageContract:
    log_group: str
    raw_log: bool
    container_attribute: str
    container: str
    json_output: bool
    priorities: tuple[str, ...]
    body_encoding: str


def load_page_contract(path: pathlib.Path = PAGE_CONTRACT) -> PageContract | str:
    """The page's contract, or why it cannot be read as one."""
    try:
        raw = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        return f"{path.name} cannot be read: {type(exc).__name__}: {exc}"
    try:
        page = PageContract(
            log_group=str(raw["logGroup"]),
            raw_log=raw["rawLog"],
            container_attribute=str(raw["containerAttribute"]),
            container=str(raw["container"]),
            json_output=raw["jsonOutput"],
            priorities=tuple(str(p) for p in listed(raw["priorities"])),
            body_encoding=str(raw["bodyEncoding"]),
        )
    except (KeyError, TypeError) as exc:
        return f"{path.name} lacks or misshapes a field the gate reads: {exc}"
    if not isinstance(page.raw_log, bool) or not isinstance(page.json_output, bool):
        return f"{path.name}: rawLog and jsonOutput must be booleans"
    if page.body_encoding not in BODY_ENCODINGS:
        return (
            f"{path.name}: bodyEncoding {page.body_encoding!r} is not one this gate holds "
            f"({', '.join(sorted(BODY_ENCODINGS))})"
        )
    if page.raw_log or not page.json_output:
        return f"{path.name}: a json-string body needs rawLog false and jsonOutput true"
    return page


def listed(value: Any) -> list:
    """`value` when it is a list; a string or a scalar is not read as one."""
    if not isinstance(value, list):
        raise TypeError(f"{value!r} is not a list")
    return value


def ticket_backs_page(contract: Contract, page: PageContract) -> list[str]:
    """Findings where the ticket does not read the page's priorities, as Falco numbers them."""
    written = {str(number): name for number, name in enumerate(rulesets.SEVERITY)}
    findings = [
        f"the ticket reads priority {p!r} on the counter, which Falco never writes: the label "
        f"is a priority's number, 0 ({written['0']}) to {len(written) - 1} "
        f"({written[str(len(written) - 1)]})"
        for p in contract.priorities
        if p not in written
    ]
    # A name Falco does not write is falco_output's finding, not this one's.
    paged = {str(rulesets.rank(p)): p for p in page.priorities if rulesets.rank(p) >= 0}
    findings += [
        f"the page reads {name} events and the ticket does not read priority {number}, Falco's "
        f"number for {name}, so no ticket backs those pages"
        for number, name in sorted(paged.items())
        if number not in contract.priorities
    ]
    findings += [
        f"the ticket reads priority {p} ({written[p]}), which the page does not read, so it "
        f"tickets detections no page raised"
        for p in contract.priorities
        if p in written and p not in paged
    ]
    return findings


def collector_config(manifest: str) -> dict | None:
    """The collector config a chart render carries, from its `relay` ConfigMap key."""
    for doc in yaml.load_all(manifest, Loader=ra._ManifestLoader):
        if isinstance(doc, dict) and doc.get("kind") == "ConfigMap":
            relay = (doc.get("data") or {}).get("relay")
            if isinstance(relay, str):
                found = yaml.safe_load(relay)
                return found if isinstance(found, dict) else None
    return None


def kind(component: str) -> str:
    """A component's type: `awsemf/falco-rule-matches` is an awsemf."""
    return component.split("/", 1)[0]


def agent_route(cfg: dict, metric: str, endpoints: set[str]) -> tuple[set[str], list[str]]:
    """(labels the Falco scrape adds to each series, findings) in the agent's config."""
    findings: list[str] = []
    receivers = cfg.get("receivers") or {}
    jobs = [
        (name, job)
        for name, receiver in receivers.items()
        if kind(name) == "prometheus"
        for job in (((receiver or {}).get("config") or {}).get("scrape_configs") or [])
        if isinstance(job, dict) and job.get("job_name") == FALCO_JOB
    ]
    if len(jobs) != 1:
        return set(), [
            f"the node agent declares {len(jobs)} scrape job(s) named {FALCO_JOB!r}, so where "
            f"{metric} leaves the node cannot be followed — it must be exactly one"
        ]
    name, job = jobs[0]
    if (receivers[name] or {}).get("trim_metric_suffixes"):
        findings.append(
            f"receiver {name} trims metric suffixes, so the counter leaves the node without the "
            f"`_total` that {metric} carries, under a name the alarm does not read"
        )
    if job.get("metric_relabel_configs"):
        findings.append(
            f"the {FALCO_JOB} scrape carries metric_relabel_configs, which this gate does not "
            f"follow: a label the alarm selects on could be rewritten after the scrape"
        )
    targets: set[str] = set()
    for rule in job.get("relabel_configs") or []:
        action = str(rule.get("action", "replace")).lower()
        if action == "replace":
            # Prometheus refuses a replace without a target, so one adds nothing.
            if rule.get("target_label"):
                targets.add(str(rule["target_label"]))
        elif action not in RELABEL_KEEPS_LABELS:
            findings.append(
                f"the {FALCO_JOB} scrape relabels with action {action!r}, which this gate does "
                f"not follow: it can add or remove labels the dimension count below omits"
            )
    for pipeline_name, pipeline in ((cfg.get("service") or {}).get("pipelines") or {}).items():
        if kind(pipeline_name) != "metrics" or name not in (pipeline.get("receivers") or []):
            continue
        for processor in pipeline.get("processors") or []:
            if kind(processor) not in INERT:
                findings.append(
                    f"the agent's {pipeline_name} pipeline runs {processor} on the scraped "
                    f"counter, which this gate does not follow"
                )
    return targets, findings + unexported(cfg, name, endpoints, metric)


def falco_floor(falco: Mapping[str, Any]) -> str:
    """The priority floor Falco loads rules at under the config `falco`."""
    return str(falco.get("priority", FALCO_DEFAULT_FLOOR))


def falco_logs(docs: Iterable[Mapping[str, Any]], namespace: str, container: str) -> list[str]:
    """Where the kubelet writes `container`'s log, for each DaemonSet in Falco's render running it."""
    paths = []
    for doc in docs:
        if doc.get("kind") != "DaemonSet":
            continue
        pod = ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}
        names = [c.get("name") for c in pod.get("containers") or [] if isinstance(c, dict)]
        if container in names:
            daemonset = (doc.get("metadata") or {}).get("name")
            paths.append(
                POD_LOG.format(
                    namespace=namespace, daemonset=daemonset, uid=POD_UID, container=container
                )
            )
    return paths


def falco_output(
    falco: Mapping[str, Any], docs: Iterable[Mapping[str, Any]], page: PageContract, namespace: str
) -> tuple[list[str], list[str]]:
    """(where Falco's container logs are written, findings on how Falco writes its events)."""
    findings = []
    if (falco.get("json_output") is True) != page.json_output:
        findings.append(
            f"Falco's json_output is {falco.get('json_output')!r}, and the contract says "
            f"{page.json_output}: the page finds the priority in the JSON line Falco writes"
        )
    stdout = falco.get("stdout_output")
    if not isinstance(stdout, dict) or stdout.get("enabled") is not True:
        findings.append(
            "Falco's stdout_output is not enabled, so no event reaches the container log the "
            "node agent reads"
        )
    floor = falco_floor(falco)
    for priority in page.priorities:
        if rulesets.rank(priority) < 0:
            findings.append(f"the page reads priority {priority!r}, which Falco does not write")
        elif rulesets.rank(floor) < rulesets.rank(priority):
            findings.append(
                f"Falco's priority floor is {floor!r}, so it writes no {priority} event for the "
                f"page to read"
            )
    paths = falco_logs(docs, namespace, page.container)
    if not paths:
        findings.append(
            f"Falco's render runs no DaemonSet container named {page.container!r}, the name the "
            f"page selects on"
        )
    return paths, findings


def container_port(template: Mapping[str, Any], target: Any) -> str:
    """The port a Service's targetPort names on a pod template, as a string."""
    for container in ((template.get("spec") or {}).get("containers")) or []:
        for port in (container or {}).get("ports") or []:
            if port.get("name") == target:
                return str(port.get("containerPort"))
    return str(target)


def loopback(host: str) -> bool:
    """Whether a receiver bound to `host` answers only its own pod."""
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def gateway_endpoints(
    cfg: dict, docs: Iterable[Mapping[str, Any]], namespace: str, client: str
) -> set[str]:
    """Every host:port at which a pod in `client` reaches the floor gateway's OTLP gRPC receivers."""
    ports = set()
    for name, receiver in (cfg.get("receivers") or {}).items():
        protocols = (receiver or {}).get("protocols") or {}
        if kind(name) != "otlp" or "grpc" not in protocols:
            continue
        bind = str((protocols["grpc"] or {}).get("endpoint") or GRPC_DEFAULT)
        host, _, port = bind.rpartition(":")
        if not loopback(host):
            ports.add(port)
    docs = list(docs)
    templates = [
        (doc.get("spec") or {}).get("template") or {}
        for doc in docs
        if doc.get("kind") in WORKLOADS
    ]
    endpoints = set()
    for doc in docs:
        spec = doc.get("spec") or {}
        selector = spec.get("selector") or {}
        if doc.get("kind") != "Service" or not selector:
            continue
        template = next(
            (
                t
                for t in templates
                if selector.items() <= ((t.get("metadata") or {}).get("labels") or {}).items()
            ),
            None,
        )
        if template is None:
            continue
        meta = doc.get("metadata") or {}
        where = meta.get("namespace") or namespace
        hosts = SERVICE_HOSTS + ((SERVICE_HOST_LOCAL,) if where == client else ())
        headless = spec.get("clusterIP") == "None"
        for port in spec.get("ports") or []:
            target = container_port(template, port.get("targetPort", port.get("port")))
            if target in ports:
                at = target if headless else port.get("port")
                endpoints |= {
                    f"{host.format(name=meta.get('name'), namespace=where)}:{at}" for host in hosts
                }
    return endpoints


def unexported(cfg: dict, receiver: str, endpoints: set[str], what: str) -> list[str]:
    """Findings on each pipeline taking `receiver` that exports to no floor gateway.

    The collector refuses a receiver in a pipeline of a signal it does not
    carry, so the pipelines that take it are all of the one signal it reads.
    """
    exporters = cfg.get("exporters") or {}
    findings = []
    for pipeline_name, pipeline in ((cfg.get("service") or {}).get("pipelines") or {}).items():
        if receiver not in (pipeline.get("receivers") or []):
            continue
        names = [str(e) for e in pipeline.get("exporters") or []]
        if not any(
            kind(e) in OTLP_EXPORTERS
            and str((exporters.get(e) or {}).get("endpoint", "")) in endpoints
            for e in names
        ):
            findings.append(
                f"the agent's {pipeline_name} pipeline sends {what} to {', '.join(names)}, none of "
                f"them an OTLP gRPC exporter to the floor gateway"
            )
    return findings


def unread(receiver: Mapping[str, Any], path: str) -> str | None:
    """Why the file log receiver does not read the log at `path`, or None when it does."""
    include = [str(g) for g in receiver.get("include") or []]
    exclude = [str(g) for g in receiver.get("exclude") or []]
    braced = [g for g in include + exclude if "{" in g]
    if braced:
        return f"matches with {braced[0]!r}, whose alternation this gate does not evaluate"
    log = pathlib.PurePosixPath(path)
    if not any(log.full_match(g) for g in include):
        return f"includes no glob matching {path}, so it never reads Falco's log"
    excluded = [g for g in exclude if log.full_match(g)]
    if excluded:
        return f"excludes {path}, Falco's log, by {excluded[0]!r}"
    return None


def agent_log_route(
    cfg: dict, page: PageContract, paths: Iterable[str], endpoints: set[str]
) -> list[str]:
    """Findings on how Falco's records leave the node, in the agent's config."""
    receivers = cfg.get("receivers") or {}
    found = [(n, r or {}) for n, r in receivers.items() if kind(n) in LOG_RECEIVERS]
    if len(found) != 1:
        return [
            f"the node agent declares {len(found)} file log receiver(s), so how Falco's records "
            f"leave the node cannot be followed — it must be exactly one"
        ]
    name, receiver = found[0]
    findings = []
    for path in paths:
        why = unread(receiver, path)
        if why:
            findings.append(f"receiver {name} {why}")
    if receiver.get("include_file_path") is not True:
        findings.append(
            f"receiver {name} does not set include_file_path, so the container operator has no "
            f"path to read {CONTAINER_ATTRIBUTE} from"
        )
    operators = list(receiver.get("operators") or [])
    parsers = [o for o in operators if isinstance(o, dict) and o.get("type") == CONTAINER_OPERATOR]
    others = [o.get("type") if isinstance(o, dict) else o for o in operators if o not in parsers]
    if others:
        findings.append(
            f"receiver {name} runs {', '.join(map(repr, others))}, which this gate does not "
            f"follow: an operator can reshape a record's body or resource"
        )
    if len(parsers) != 1:
        findings.append(
            f"receiver {name} runs {len(parsers)} container operator(s), and one sets "
            f"{CONTAINER_ATTRIBUTE}"
        )
    elif parsers[0].get("add_metadata_from_filepath") is False:
        findings.append(
            f"receiver {name}'s container operator has add_metadata_from_filepath off, so it "
            f"sets no {CONTAINER_ATTRIBUTE}"
        )
    if page.container_attribute != CONTAINER_ATTRIBUTE:
        findings.append(
            f"the page selects on {page.container_attribute}, and the container operator writes "
            f"the container's name as {CONTAINER_ATTRIBUTE}"
        )
    pipelines = [
        (pipeline_name, pipeline)
        for pipeline_name, pipeline in ((cfg.get("service") or {}).get("pipelines") or {}).items()
        if kind(pipeline_name) == "logs" and name in (pipeline.get("receivers") or [])
    ]
    if not pipelines:
        findings.append(f"no logs pipeline takes receiver {name}, so no record leaves the node")
    for pipeline_name, pipeline in pipelines:
        for processor in pipeline.get("processors") or []:
            if kind(processor) not in LOG_INERT:
                findings.append(
                    f"the agent's {pipeline_name} pipeline runs {processor} on Falco's records, "
                    f"which this gate does not follow"
                )
    return findings + unexported(cfg, name, endpoints, "Falco's records")


def gateway_log_route(cfg: dict, page: PageContract) -> tuple[str, list[str]]:
    """The one CloudWatch Logs exporter Falco's records reach, and every finding on their way."""
    findings: list[str] = []
    carried: list[tuple[str, str]] = []
    for pipeline_name, pipeline in ((cfg.get("service") or {}).get("pipelines") or {}).items():
        receivers = [kind(r) for r in pipeline.get("receivers") or []]
        if kind(pipeline_name) != "logs" or "otlp" not in receivers:
            continue
        for processor in pipeline.get("processors") or []:
            if kind(processor) not in LOG_INERT:
                findings.append(
                    f"pipeline {pipeline_name}: {processor} is a processor this gate does not "
                    f"follow on a record"
                )
        carried += [
            (pipeline_name, e)
            for e in pipeline.get("exporters") or []
            if kind(e) == "awscloudwatchlogs"
        ]
    if len(carried) != 1:
        where = ", ".join(f"{e} (pipeline {p})" for p, e in carried) or "none"
        findings.append(
            f"Falco's records reach {len(carried)} CloudWatch Logs exporter(s): {where}. They "
            f"must reach one — none and the page reads nothing, two and each event is written "
            f"twice"
        )
        return "", findings
    _, exporter = carried[0]
    spec = (cfg.get("exporters") or {}).get(exporter) or {}
    group = page.log_group.replace(CLUSTER, CLUSTER_ENV)
    if spec.get("log_group_name") != group:
        findings.append(
            f"{exporter} writes to the log group {spec.get('log_group_name')!r}, and the page "
            f"reads {page.log_group!r}, which the gateway writes as {group!r}"
        )
    if (spec.get("raw_log") is True) != page.raw_log:
        findings.append(
            f"{exporter} has raw_log {spec.get('raw_log')!r}, and the contract says "
            f"{page.raw_log}: a raw record is the body alone, with no resource to carry "
            f"{page.container_attribute}"
        )
    return exporter, findings


def filter_drops(name: str, spec: Mapping[str, Any], metric: str) -> bool | str:
    """Whether filter processor `name` drops `metric`, or why that cannot be read."""
    keys = set(spec) - {"error_mode"}
    conditions = (spec.get("metrics") or {}) if keys == {"metrics"} else None
    if conditions is None or set(conditions) != {"metric"}:
        return f"{name} is configured some way other than metrics.metric conditions"
    drops = False
    for condition in conditions.get("metric") or []:
        m = FILTER_CONDITION.match(str(condition).strip())
        if m is None:
            return f"{name} has the condition {condition!r}, which this gate does not evaluate"
        operator, value = m.groups()
        drops = drops or ((value == metric) == (operator == "=="))
    return drops


def transform_sets(name: str, spec: Mapping[str, Any]) -> set[str] | str:
    """The datapoint attributes transform processor `name` sets, or why that cannot be read."""
    out: set[str] = set()
    for group in spec.get("metric_statements") or []:
        if not isinstance(group, dict) or group.get("context") != "datapoint":
            return f"{name} has statements outside datapoint context, which this gate does not read"
        for statement in group.get("statements") or []:
            m = SET_ATTRIBUTE.match(str(statement).strip())
            if m is None:
                return f"{name} has the statement {statement!r}, which this gate does not follow"
            out.add(m.group(1))
    if set(spec) - {"error_mode", "metric_statements"}:
        return f"{name} transforms something other than metrics, which this gate does not read"
    return out


@dataclass(frozen=True)
class Route:
    """Where the counter lands in the floor gateway, and what is set on it on the way."""

    exporter: str
    sets: frozenset[str]


def gateway_route(cfg: dict, contract: Contract) -> tuple[Route | None, list[str]]:
    """The one awsemf exporter the counter reaches, and every finding on its way."""
    findings: list[str] = []
    processors = cfg.get("processors") or {}
    exporters = cfg.get("exporters") or {}
    carried: list[tuple[str, str, frozenset[str]]] = []
    for pipeline_name, pipeline in ((cfg.get("service") or {}).get("pipelines") or {}).items():
        receivers = [kind(r) for r in pipeline.get("receivers") or []]
        if kind(pipeline_name) != "metrics" or "otlp" not in receivers:
            continue
        passes = True
        sets: set[str] = set()
        for processor in pipeline.get("processors") or []:
            spec = processors.get(processor) or {}
            verdict: bool | set[str] | str
            if kind(processor) == "filter":
                verdict = filter_drops(processor, spec, contract.metric)
            elif kind(processor) == "transform":
                verdict = transform_sets(processor, spec)
            elif kind(processor) in INERT:
                continue
            else:
                verdict = f"{processor} is a processor this gate does not follow"
            if isinstance(verdict, str):
                findings.append(f"pipeline {pipeline_name}: {verdict}")
            elif isinstance(verdict, bool):
                passes = passes and not verdict
            else:
                sets |= verdict
        if passes:
            carried += [
                (pipeline_name, e, frozenset(sets))
                for e in pipeline.get("exporters") or []
                if kind(e) == "awsemf"
            ]
    if len(carried) != 1:
        where = ", ".join(f"{e} (pipeline {p})" for p, e, _ in carried) or "none"
        findings.append(
            f"{contract.metric} reaches {len(carried)} awsemf exporter(s): {where}. It must "
            f"reach one — none and the alarm reads nothing, two and it counts each match twice"
        )
        return None, findings
    _, exporter, route_sets = carried[0]
    spec = exporters.get(exporter) or {}
    if spec.get("namespace") != contract.namespace:
        findings.append(
            f"{exporter} writes to namespace {spec.get('namespace')!r}, and the alarm reads "
            f"{contract.namespace!r}"
        )
    if spec.get("metric_declarations"):
        findings.append(
            f"{exporter} has metric_declarations, which choose the dimensions CloudWatch keeps; "
            f"this gate does not evaluate them, so it cannot say the alarm's survive"
        )
    retained = spec.get("retain_initial_value_of_delta_metric") is True
    if retained != contract.first_value_retained:
        findings.append(
            f"{exporter} has retain_initial_value_of_delta_metric "
            f"{spec.get('retain_initial_value_of_delta_metric')!r}, and the contract says "
            f"{contract.first_value_retained}: a series' first point is the rule's first match"
        )
    for other, other_spec in exporters.items():
        if (
            kind(other) == "awsemf"
            and other != exporter
            and (other_spec or {}).get("retain_initial_value_of_delta_metric") is True
        ):
            findings.append(
                f"{other} keeps first values too, and carries other counters: it writes each one "
                f"at its whole total as a single difference after a gateway restart, and after "
                f"any five minutes without a point for it"
            )
    overwritten = sorted(route_sets & FALCO_LABELS)
    if overwritten:
        findings.append(
            f"a transform on the counter's way sets {', '.join(overwritten)}, overwriting the "
            f"label Falco writes"
        )
    missing = [d for d in contract.dimensions if d not in FALCO_LABELS | route_sets]
    if missing:
        findings.append(
            f"{contract.metric} reaches {exporter} without {', '.join(missing)}: neither Falco "
            f"writes it nor a transform on the way sets it, and the alarm selects on it"
        )
    return Route(exporter, route_sets), findings


@dataclass(frozen=True)
class Rule:
    priority: int
    tags: frozenset[str]


def loaded_rules(texts: Iterable[str], floor: str) -> dict[str, Rule]:
    """Every rule the given rule files leave enabled at or above `floor`, tags merged by name.

    An appended or overridden definition adds its tags to the rule's, since
    Falco writes one label per tag the loaded rule ends with, and the last
    definition that says `enabled` decides whether it loads at all.
    """
    priorities: dict[str, int] = {}
    tags: dict[str, set[str]] = {}
    enabled: dict[str, bool] = {}
    for text in texts:
        for item in yaml.safe_load(text) or []:
            if not isinstance(item, dict) or "rule" not in item:
                continue
            name = str(item["rule"])
            if "priority" in item:
                priorities[name] = rulesets.rank(str(item["priority"]))
            if "enabled" in item:
                enabled[name] = item["enabled"] is not False
            tags.setdefault(name, set()).update(str(t) for t in item.get("tags") or [])
    return {
        name: Rule(rank, frozenset(tags[name]))
        for name, rank in priorities.items()
        if 0 <= rank <= rulesets.rank(floor) and enabled.get(name, True)
    }


def rule_texts(falco: Mapping[str, Any], falcoctl: Mapping[str, Any], env: str) -> list[str]:
    """The rule files Falco reads in `env`, given its falco and falcoctl configs.

    Read the way check-falco-rule-floor.py reads them, and through its code; a
    ref that does not resolve is that gate's finding and adds no text here.
    """
    files, dirs = rulesets.read_paths(dict(falco), env)
    refs = ((falcoctl.get("artifact") or {}).get("install") or {}).get("refs") or []
    texts: list[str] = []
    for ref in refs:
        for fname, text in (rulesets.rulesfile(ref) or {}).items():
            if rulesets.reachable(f"{rulesets.FALCO_DIR}/{fname}", files, dirs):
                texts.append(text)
    return texts


def dimensions(rule: Rule, targets: Iterable[str], sets: Iterable[str]) -> int:
    """How many dimensions a series of `rule` carries into CloudWatch."""
    return len(
        FALCO_LABELS
        | {TAG_LABEL.format(t) for t in rule.tags}
        | set(targets)
        | set(sets)
        | {OTEL_LIB}
    )


def render_unit(unit: Any, env: str) -> tuple[dict, list[dict]]:
    """A unit's collector config, and every object its render holds."""
    ok, message, manifest = ra.template(unit, env)
    if not ok:
        sys.exit(gatelib.cannot_read(f"the {env} render of {unit.path}", [message]))
    cfg = collector_config(manifest)
    if cfg is None:
        sys.exit(
            gatelib.cannot_read(
                f"the {env} render of {unit.path}", ["no ConfigMap carries a `relay` config"]
            )
        )
    docs = yaml.load_all(manifest, Loader=ra._ManifestLoader)
    return cfg, [doc for doc in docs if isinstance(doc, dict)]


def main() -> int:
    contract = load_contract()
    page = load_page_contract()
    if isinstance(contract, str) or isinstance(page, str):
        for unreadable in (contract, page):
            if isinstance(unreadable, str):
                print(f"FAIL  {unreadable}")
        return 1
    gatelib.require("helm")
    units = {u.path: u for u in ra.discover()}
    missing = [p for p in (AGENT, GATEWAY, FALCO) if p not in units]
    if missing:
        print(
            f"FAIL  no ApplicationSet renders {', '.join(missing)}, so Falco's detections have "
            f"no route"
        )
        return 1
    archive = gatelib.chart_archive_or_exit(*rulesets.chart_pin())
    envs = sorted(set(rulesets.environments()) & set(ra.ENVIRONMENTS))
    if not envs:
        print("FAIL  Falco renders for no environment the floor gateway does, so nothing was read")
        return 1

    findings = ticket_backs_page(contract, page)
    widest: tuple[int, str, str] = (0, "", "")
    exporter = logs_exporter = ""
    for env in envs:
        agent_cfg, _ = render_unit(units[AGENT], env)
        gateway_cfg, gateway_docs = render_unit(units[GATEWAY], env)
        endpoints = gateway_endpoints(
            gateway_cfg, gateway_docs, units[GATEWAY].namespace, units[AGENT].namespace
        )
        if not endpoints:
            findings.append(
                f"{env}: the floor gateway renders no Service that reaches its OTLP gRPC "
                f"receiver, so neither route arrives at it"
            )
        docs = rulesets.manifest(archive, env)
        falco, falcoctl = rulesets.configs(docs, env)
        paths, found = falco_output(falco, docs, page, units[FALCO].namespace)
        findings += [f"{env}: {f}" for f in found]
        findings += [f"{env}: {f}" for f in agent_log_route(agent_cfg, page, paths, endpoints)]
        logs_exporter, found = gateway_log_route(gateway_cfg, page)
        findings += [f"{env}: {f}" for f in found]
        targets, found = agent_route(agent_cfg, contract.metric, endpoints)
        findings += [f"{env}: {f}" for f in found]
        route, found = gateway_route(gateway_cfg, contract)
        findings += [f"{env}: {f}" for f in found]
        if route is None:
            continue
        exporter = route.exporter
        rules = loaded_rules(rule_texts(falco, falcoctl, env), falco_floor(falco))
        if not rules:
            findings.append(f"{env}: Falco loads no rule, so there is no series to count")
        for name, rule in sorted(rules.items()):
            count = dimensions(rule, targets, route.sets)
            widest = max(widest, (count, env, name))
            if count > contract.max_dimensions:
                findings.append(
                    f"{env}: a series of rule {name!r} carries {count} dimensions, more than the "
                    f"{contract.max_dimensions} CloudWatch extracts, so the record is written and "
                    f"its metric never is"
                )

    if findings or rulesets.failures:
        for f in [*findings, *(f"rule sets: {f}" for f in rulesets.failures)]:
            print(f"FAIL  {f}")
        return 1
    count, env, name = widest
    print(
        f"falco floor alarm OK: in {', '.join(envs)} Falco's JSON events reach {logs_exporter} "
        f"in {page.log_group}, each carrying {page.container_attribute}={page.container}, and "
        f"{contract.metric} reaches {exporter} in {contract.namespace} with "
        f"{', '.join(contract.dimensions)}, its first value kept, and at most {count} of "
        f"{contract.max_dimensions} dimensions ({name!r} in {env})."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
