#!/usr/bin/env python3
"""check-druid-runtime.py — the catalog's Druid chart renders a cluster Druid can run.

WHY THIS EXISTS

The Druid chart passed every gate here while carrying five defects that only a
running cluster showed. The kx seat brought it up on kind and found each one:

  * The peon's runtime.properties joined two YAML blocks, and the second one's
    "|-" header landed on the end of the first one's last line, so the peon read
    `druid.monitoring.monitors=[…]    |-`. Any other property in that place
    would have been misread.
  * Druid reads a peon's log from the container named "main" and from no other,
    and the chart named its peon container something else. The log the task
    runner stored in S3 for every task was the API server's error.
  * log4j2 logged at debug from the root, so every library's debug output went
    into each process's log and into each task log.
  * Jetty 12 answers 400 "Invalid SNI" to an HTTPS request whose Host is not a
    name in the server certificate, and Druid turns that check on by default.
    The kubelet probes each pod at its IP, the overlord reaches each peon at its
    IP, and the chart's certificate names no pod IP, so no pod became Ready.
  * The overlord's runtime set druid.indexer.runner.graceTerminationPeriodSeconds
    to PT90S. Druid 39 binds it as a whole number of seconds, so the period
    failed to deserialize and the overlord stopped at startup.

Each of those rendered, schema-checked and scanned clean. This gate holds what
Druid needs from the render, so the next one fails here instead of on a cluster.

WHAT THIS CHECKS

Every catalog chart whose values run an apache/druid image is rendered for each
environment, the way scripts/catalog.py renders it. Then:

  1. Every line of every runtime.properties a ConfigMap carries is a whole line
     of a runtime string in the chart's values, and every line those strings
     hold reaches one.
  2. Every PodTemplate a ConfigMap carries for the Kubernetes task runner has a
     container with the name Druid reads a peon's log from.
  3. Every log4j2.xml a ConfigMap carries names its root level, at info or
     coarser.
  4. A pod that runs with strict SNI host checking on is reached only at names
     the chart's certificates carry. Each HTTPS probe must set a Host header
     they cover. No peon may run that way, since the overlord reaches a peon at
     its pod IP.
  5. Every property Druid binds as a number carries a whole number.

A Druid chart that renders no runtime.properties, no PodTemplate or no
log4j2.xml in any environment fails, since the check reading it read nothing.

Checks 2, 4 and 5 rest on Druid's source, read at the version in DRUID_READ_AT. A
chart running any other version fails until someone reads those lines again at
its version and moves DRUID_READ_AT, so a Druid bump cannot carry them silently.

Exit status: 0 when every chart holds all five, 1 on a finding, and 2
(CANNOT_RUN) when helm is missing, a render ran out of time, or no catalog chart
runs Druid.
"""

from __future__ import annotations

import importlib.util
import ipaddress
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import gatelib
import yaml

import catalog

# The module file is hyphenated, so it loads by path. Registering it in
# sys.modules before exec_module is what lets its dataclasses resolve their
# annotations.
_ra_path = Path(__file__).resolve().parent / "render-addons.py"
_spec = importlib.util.spec_from_file_location("render_addons", _ra_path)
assert _spec and _spec.loader, f"{_ra_path} is not loadable as a module"
render_addons = importlib.util.module_from_spec(_spec)
sys.modules["render_addons"] = render_addons
_spec.loader.exec_module(render_addons)

# Every environment CI's validate job renders the catalog for.
ENVIRONMENTS: list[str] = list(render_addons.ENVIRONMENTS)

# The image a chart must run for this gate to read it as Druid.
DRUID_IMAGE = re.compile(
    r"^(?:docker\.io/)?apache/druid:(?P<version>[0-9][^@\s]*)(?:@sha256:[0-9a-f]{64})?$"
)

# Druid's source, read at its druid-39.0.0 tag. Checks 2, 4 and 5 rest on the lines
# cited below. A chart running another version fails until they are read again
# at that version's tag and this moves.
DRUID_READ_AT = "39.0.0"

# KubernetesPeonClient reads a peon's log with .inContainer("main") (lines 199
# and 233, the same at druid-36.0.0), and the task runner stores what it reads
# as the task's log.
PEON_LOG_CONTAINER = "main"
PEON_LOG_SOURCE = "KubernetesPeonClient.java:199 and 233"

# JettyServerModule sets the TLS connector's SNI host check from this property
# (lines 317-318), and ServerConfig defaults it to true (lines 286-287). Jetty
# 12.1.13's SecureRequestCustomizer then refuses a request whose Host the server
# certificate does not name, with 400 "Invalid SNI", checking against the
# server's own certificate when the client sent no SNI.
STRICT_SNI = "druid.server.http.enforceStrictSNIHostChecking"
STRICT_SNI_DEFAULT = True

# KubernetesPeonLifecycle gives a peon's location as its pod IP, and the
# overlord reaches the peon there.
PEON_LOCATION_SOURCE = "KubernetesPeonLifecycle.java:319-325"

# Root levels at info or coarser, as log4j2 names them.
COARSE_ENOUGH = {"info", "warn", "error", "fatal", "off"}

# Properties Druid binds as a number, and what each binds to. A value that is
# not a whole number, such as the period PT90S, fails to deserialize and stops
# the process at startup. KubernetesTaskRunnerStaticConfig binds this one as a
# Long of seconds (lines 80-84). At druid-36.0.0 the field carried no
# @JsonProperty, so the line was ignored.
NUMERIC_PROPERTIES = {
    "druid.indexer.runner.graceTerminationPeriodSeconds": (
        "a whole number of seconds (KubernetesTaskRunnerStaticConfig.java:80-84)"
    ),
}
WHOLE_NUMBER = re.compile(r"^-?[0-9]+$")

# The kinds whose pod template a chart renders directly, at spec.template.spec.
WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}
PROBES = ("startupProbe", "readinessProbe", "livenessProbe")

# One line of a Java properties file: a key, then "=", ":" or whitespace, then
# the value. Continuation lines are not read, as no Druid property here uses one.
PROPERTY = re.compile(r"^(?P<key>[^=:\s]+)\s*(?:[=:]\s*|\s+)?(?P<value>.*)$")

# A Host header's server name: a bracketed IPv6 address or a name, then a port.
HOST_PORT = re.compile(r"^(?:\[(?P<v6>[^\]]+)\]|(?P<name>[^:]+))(?::\d+)?$")


@dataclass(frozen=True)
class Pod:
    """A pod spec the chart ships, and where it was found."""

    where: str
    spec: dict[str, Any]
    peon: bool


@dataclass
class Corpus:
    """What a chart's renders held, counted so an empty read is visible."""

    properties: int = 0
    pod_templates: int = 0
    log4j2: int = 0
    https_probes: int = 0


def merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    """`over` merged onto `base` as helm merges values files: maps key by key."""
    out = dict(base)
    for key, value in over.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = merge(out[key], value)
        else:
            out[key] = value
    return out


def merged_values(chart: catalog.CatalogChart) -> dict[str, Any]:
    """The chart's values with its tenant inputs over them.

    A values file that is missing is left to the render, which reports it.
    """
    merged: dict[str, Any] = {}
    for path in chart.value_files:
        if path.is_file():
            docs = gatelib.read_yaml_all(path)
            if docs and isinstance(docs[0], dict):
                merged = merge(merged, docs[0])
    return merged


def druid_version(values: dict[str, Any]) -> str | None:
    """The Druid version the values run, or None for a chart that runs no Druid."""
    image = values.get("image")
    uri = image.get("uri") if isinstance(image, dict) else None
    match = DRUID_IMAGE.match(uri) if isinstance(uri, str) else None
    return match.group("version") if match else None


def runtime_strings(node: Any) -> list[str]:
    """Every string a key named runtime holds, anywhere in the values."""
    if isinstance(node, dict):
        out: list[str] = []
        for key, value in node.items():
            if key == "runtime" and isinstance(value, str):
                out.append(value)
            else:
                out += runtime_strings(value)
        return out
    if isinstance(node, list):
        return [s for item in node for s in runtime_strings(item)]
    return []


def properties(text: str) -> dict[str, str]:
    """The keys and values of a Java properties file, one property to a line."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#!":
            continue
        match = PROPERTY.match(line)
        if match:
            out[match["key"]] = match["value"]
    return out


def strict_sni(value: str) -> bool | None:
    """The property's value as a boolean, or None for one that is neither."""
    lowered = value.strip().lower()
    if lowered in ("true", "false"):
        return lowered == "true"
    return None


def name_of(doc: dict[str, Any]) -> str:
    return str((doc.get("metadata") or {}).get("name", "?"))


def documents(manifests: str) -> list[dict[str, Any]]:
    return [d for d in yaml.safe_load_all(manifests) if isinstance(d, dict)]


def configmaps(docs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [d for d in docs if d.get("kind") == "ConfigMap"]


def data_of(configmap: dict[str, Any]) -> dict[str, Any]:
    data = configmap.get("data")
    return data if isinstance(data, dict) else {}


def properties_files(configmap: dict[str, Any]) -> list[tuple[str, str]]:
    """(key, text) for each properties file a ConfigMap carries for Druid.

    A process reads its own runtime.properties and the cluster's
    common.runtime.properties, so both are keys here.
    """
    return [
        (key, text)
        for key, text in sorted(data_of(configmap).items())
        if key.endswith("runtime.properties") and isinstance(text, str)
    ]


def check_properties(
    where: str, docs: list[dict[str, Any]], sources: list[str], corpus: Corpus
) -> list[str]:
    """Check 1: each runtime.properties line is a whole line of a values string."""
    allowed = {line for text in sources for line in text.splitlines()}
    reached: set[str] = set()
    problems = []
    for cm in configmaps(docs):
        for key, text in properties_files(cm):
            corpus.properties += 1
            problems += foreign_lines(
                f"{where}: ConfigMap {name_of(cm)}, {key}", text, allowed, reached
            )
    wanted = {line for text in sources for line in text.splitlines() if line.strip()}
    for line in sorted(wanted - reached):
        problems.append(
            f"{where}: {line!r}, a line of a runtime string in the chart's values, "
            "reaches no runtime.properties."
        )
    return problems


def foreign_lines(here: str, text: str, allowed: set[str], reached: set[str]) -> list[str]:
    """The lines of one properties file that are no whole line of a values string."""
    problems = []
    for number, line in enumerate(text.splitlines(), 1):
        reached.add(line)
        if line not in allowed:
            problems.append(
                f"{here} line {number}, "
                f"{line!r}, is no whole line of a runtime string in the chart's values. "
                "Two toYaml blocks in a row put the second one's header on the end of "
                "the first one's last line; join the strings in one block instead."
            )
    return problems


def pod_templates(where: str, docs: list[dict[str, Any]]) -> tuple[list[Pod], list[str]]:
    """Every PodTemplate a ConfigMap carries, and each YAML key that does not parse."""
    found, problems = [], []
    for cm in configmaps(docs):
        for key, value in sorted(data_of(cm).items()):
            if not key.endswith((".yaml", ".yml")) or not isinstance(value, str):
                continue
            here = f"{where}: ConfigMap {name_of(cm)}, {key}"
            try:
                doc = yaml.safe_load(value)
            except yaml.YAMLError as exc:
                problems.append(f"{here} does not parse as YAML: {exc}")
                continue
            if isinstance(doc, dict) and doc.get("kind") == "PodTemplate":
                spec = (doc.get("template") or {}).get("spec") or {}
                found.append(Pod(here, spec, peon=True))
    return found, problems


def check_log_container(templates: list[Pod]) -> list[str]:
    """Check 2: each peon PodTemplate has the container Druid reads the log from."""
    problems = []
    for pod in templates:
        names = [c.get("name") for c in pod.spec.get("containers") or []]
        if PEON_LOG_CONTAINER not in names:
            problems.append(
                f"{pod.where}: the peon's containers are named {names}. Druid reads a "
                f"peon's log only from the one named {PEON_LOG_CONTAINER!r} "
                f"({PEON_LOG_SOURCE} at druid-{DRUID_READ_AT}), so the log the task runner "
                "stores for each task would be the API server's error, not the peon's."
            )
    return problems


def check_log_level(where: str, docs: list[dict[str, Any]], corpus: Corpus) -> list[str]:
    """Check 3: each log4j2.xml names a root level at info or coarser."""
    problems = []
    for cm in configmaps(docs):
        text = data_of(cm).get("log4j2.xml")
        if not isinstance(text, str):
            continue
        corpus.log4j2 += 1
        here = f"{where}: ConfigMap {name_of(cm)}, log4j2.xml"
        try:
            root = ET.fromstring(text)
        except ET.ParseError as exc:
            problems.append(f"{here} does not parse as XML: {exc}")
            continue
        logger = root.find("./Loggers/Root")
        level = logger.get("level") if logger is not None else None
        if level is None:
            problems.append(f"{here} names no root level. Set the root logger's level to info.")
        elif level.lower() not in COARSE_ENOUGH:
            problems.append(
                f"{here} logs at {level} from the root, so every library's {level} output "
                "goes into each process's log and each task log. Set the root to info, and "
                "make one named logger finer where one is needed."
            )
    return problems


def check_numbers(where: str, docs: list[dict[str, Any]]) -> list[str]:
    """Check 5: each property Druid binds as a number carries a whole number."""
    problems = []
    for cm in configmaps(docs):
        for key, text in properties_files(cm):
            for name, value in properties(text).items():
                if name in NUMERIC_PROPERTIES and not WHOLE_NUMBER.match(value):
                    problems.append(
                        f"{where}: ConfigMap {name_of(cm)}, {key}: {name}={value}. Druid "
                        f"{DRUID_READ_AT} binds it as {NUMERIC_PROPERTIES[name]}, so a value "
                        "that is not a whole number stops the process at startup."
                    )
    return problems


def workload_pods(where: str, docs: list[dict[str, Any]]) -> list[Pod]:
    """Every pod spec a workload the chart renders directly carries."""
    out = []
    for doc in docs:
        if doc.get("kind") in WORKLOAD_KINDS:
            spec = ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}
            out.append(Pod(f"{where}: {doc['kind']} {name_of(doc)}", spec, peon=False))
    return out


def certified(docs: list[dict[str, Any]]) -> tuple[set[str], set[Any]]:
    """The DNS names and IP addresses the chart's server certificates carry."""
    names: set[str] = set()
    addresses: set[Any] = set()
    for doc in docs:
        group = str(doc.get("apiVersion", "")).rpartition("/")[0]
        spec = doc.get("spec") or {}
        if doc.get("kind") != "Certificate" or group != "cert-manager.io" or spec.get("isCA"):
            continue
        names |= {str(n).lower() for n in spec.get("dnsNames") or []}
        for address in spec.get("ipAddresses") or []:
            try:
                addresses.add(ipaddress.ip_address(str(address)))
            except ValueError:
                continue
    return names, addresses


def covers(names: set[str], addresses: set[Any], host: str) -> bool:
    """Whether a certificate carrying these names covers `host`.

    As Jetty 12.1.13's X509.matches decides (lines 178-202): an exact name, a
    wildcard's domain or a name one label under it, or an IP address the
    certificate lists.
    """
    host = host.lower()
    wilds = {n[2:] for n in names if n.startswith("*.")}
    if host in names or host in wilds:
        return True
    _, dot, domain = host.partition(".")
    if dot and domain in wilds:
        return True
    try:
        return ipaddress.ip_address(host) in addresses
    except ValueError:
        return False


def server_name(host: str) -> str:
    """A Host header's server name, without its port or IPv6 brackets."""
    match = HOST_PORT.match(host.strip())
    return (match["v6"] or match["name"]) if match else host.strip()


def probe_host(http: dict[str, Any]) -> str | None:
    """The Host the kubelet sends with an httpGet probe, or None for the pod's IP."""
    for header in http.get("httpHeaders") or []:
        if str(header.get("name", "")).lower() == "host":
            return server_name(str(header.get("value", "")))
    host = http.get("host")
    return server_name(str(host)) if host else None


def https_probes(spec: dict[str, Any]) -> Iterator[tuple[str, str, dict[str, Any]]]:
    """(container, probe, httpGet) for each HTTPS probe a pod spec carries."""
    for container in spec.get("containers") or []:
        for kind in PROBES:
            http = (container.get(kind) or {}).get("httpGet")
            if isinstance(http, dict) and str(http.get("scheme", "HTTP")).upper() == "HTTPS":
                yield str(container.get("name", "?")), kind, http


def check_sni(pods: list[Pod], docs: list[dict[str, Any]], corpus: Corpus) -> list[str]:
    """Check 4: a pod running the strict SNI check is reached at certified names."""
    runtime = {
        name_of(cm): {k: v for _, text in properties_files(cm) for k, v in properties(text).items()}
        for cm in configmaps(docs)
    }
    names, addresses = certified(docs)
    problems = []
    for pod in pods:
        mounted = [
            v["configMap"].get("name")
            for v in pod.spec.get("volumes") or []
            if isinstance(v.get("configMap"), dict)
        ]
        settings = {runtime[n][STRICT_SNI] for n in mounted if STRICT_SNI in runtime.get(n, {})}
        readings = {s: strict_sni(s) for s in settings}
        unreadable = sorted(s for s, reading in readings.items() if reading is None)
        if unreadable:
            problems.append(
                f"{pod.where}: {STRICT_SNI} is {unreadable[0]!r}, which is neither true nor false."
            )
            continue
        if len(set(readings.values())) > 1:
            problems.append(
                f"{pod.where}: the ConfigMaps it mounts set {STRICT_SNI} both true and false. "
                "Set it in one place."
            )
            continue
        strict = next(iter(readings.values())) if readings else STRICT_SNI_DEFAULT
        probes = list(https_probes(pod.spec))
        corpus.https_probes += len(probes)
        if not strict:
            continue
        for container, kind, http in probes:
            host = probe_host(http)
            if host is None:
                problems.append(
                    f"{pod.where}: container {container}'s {kind} reaches port "
                    f"{http.get('port')} at the pod's IP, which no certificate here names, so "
                    f'with {STRICT_SNI} on, Jetty answers it 400 "Invalid SNI". Give the probe '
                    "a Host header the certificate names, or turn the check off."
                )
            elif not covers(names, addresses, host):
                problems.append(
                    f"{pod.where}: container {container}'s {kind} sends Host {host!r}, which no "
                    f'certificate here names, so with {STRICT_SNI} on, Jetty answers it 400 "Invalid '
                    'SNI".'
                )
        if pod.peon:
            problems.append(
                f"{pod.where}: the overlord reaches a peon at its pod IP ({PEON_LOCATION_SOURCE} "
                f"at druid-{DRUID_READ_AT}), which no certificate here names, so with "
                f"{STRICT_SNI} on, every call to the peon is refused. Turn the check off for the "
                "peon, or give each peon a certificate that carries its pod IP."
            )
    return problems


def check_chart(
    chart: catalog.CatalogChart, values: dict[str, Any], version: str
) -> tuple[list[str], str]:
    """Every finding about one Druid chart, and the line that sums up what it read.

    Raises catalog.CannotRender when a render reached no verdict.
    """
    problems = []
    if version != DRUID_READ_AT:
        problems.append(
            f"{chart.path} runs Druid {version}, and checks 2, 4 and 5 rest on Druid's "
            f"source read at {DRUID_READ_AT}. Read KubernetesPeonClient (the log container), "
            "JettyServerModule and ServerConfig (the SNI check), KubernetesPeonLifecycle "
            "(a peon's location) and KubernetesTaskRunnerStaticConfig (the numbers) at "
            f"druid-{version}, then move DRUID_READ_AT."
        )
    sources = runtime_strings(values)
    corpus = Corpus()
    for env in ENVIRONMENTS:
        where = f"{chart.path} ({env})"
        try:
            docs = documents(catalog.render(chart, env))
        except catalog.RenderFailed as exc:
            problems.append(f"{where} did not render:\n{exc}")
            continue
        templates, unparsed = pod_templates(where, docs)
        corpus.pod_templates += len(templates)
        problems += unparsed
        problems += check_properties(where, docs, sources, corpus)
        problems += check_log_container(templates)
        problems += check_log_level(where, docs, corpus)
        problems += check_sni(workload_pods(where, docs) + templates, docs, corpus)
        problems += check_numbers(where, docs)
    for count, what, check in (
        (corpus.properties, "runtime.properties", 1),
        (corpus.pod_templates, "PodTemplate for the Kubernetes task runner", 2),
        (corpus.log4j2, "log4j2.xml", 3),
    ):
        if not count:
            problems.append(
                f"{chart.path} renders no {what} in any environment, so check {check} read nothing."
            )
    summary = (
        f"{chart.path} (Druid {version}): {corpus.properties} runtime.properties, "
        f"{corpus.pod_templates} PodTemplates, {corpus.log4j2} log4j2.xml and "
        f"{corpus.https_probes} HTTPS probes across {len(ENVIRONMENTS)} environments"
    )
    return problems, summary


def main() -> int:
    gatelib.require("helm")
    charts = []
    for chart in catalog.discover():
        values = merged_values(chart)
        version = druid_version(values)
        if version is not None:
            charts.append((chart, values, version))
    if not charts:
        print(
            f"Cannot run: no chart matching {catalog.CHART_GLOB} runs an apache/druid image, "
            "so this gate read nothing. A renamed directory or a moved image key looks "
            "exactly like this."
        )
        return gatelib.CANNOT_RUN
    problems: list[str] = []
    summaries = []
    for chart, values, version in charts:
        try:
            found, summary = check_chart(chart, values, version)
        except catalog.CannotRender as exc:
            print(f"Cannot run: {exc}. This gate reached no verdict on {chart.path}.")
            return gatelib.CANNOT_RUN
        problems += found
        summaries.append(summary)
    if problems:
        print("The catalog's Druid chart renders something Druid cannot run as it is:\n")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    for summary in summaries:
        print(f"ok: {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
