"""Unit tests for the render gate's discovery and failure classification.

render-addons is the corpus every other render-based gate reads: the image-pin
gate and the policy-admission gate both import its `discover()` rather than
re-deriving which chart a path belongs to. A unit it does not find is a unit
three gates never examine, and all three print a count derived from the same
short list — so the omission reports itself as a complete run.

It fetches every chart from a registry, so the positive-control sweep exempts
it. These exercise what decides the result without a network: which units exist,
where each is fetched from, and what a render is handed. What an unavailable
chart means is registry.py's, and is held in test_registry. TheGateRunWhole runs
main() end to end over a fixture catalog whose charts fakeregistry serves through
registry.py's own client, rendered by the real helm.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import pathlib
import shutil
import tempfile
import unittest
from typing import Any
from unittest import mock

import fakeregistry as fake
import yaml
from gateloader import load

gate = load("render-addons")

HAS_HELM = shutil.which("helm") is not None


def appset(sources, generators=None, destination=None):
    doc: dict[str, Any] = {
        "kind": "ApplicationSet",
        "spec": {"template": {"spec": {"sources": sources}}},
    }
    if generators is not None:
        doc["spec"]["generators"] = generators
    if destination is not None:
        doc["spec"]["template"]["spec"]["destination"] = destination
    return doc


class OciReferences(unittest.TestCase):
    """ArgoCD resolves the OCI digest from repoURL, so the shape of it decides.

    Appending the chart name to a repoURL that already ends in it produces
    `.../karpenter/karpenter`, which is not a package.
    """

    def unit(self, repo, chart):
        return gate.Unit(
            appset="a.yaml", chart=chart, version="1.0.0", repo=repo, path="addons/x/y"
        )

    def test_a_repo_url_ending_in_the_chart_name_is_used_as_is(self):
        u = self.unit("oci://public.ecr.aws/karpenter/karpenter", "karpenter")
        self.assertEqual(u.oci_ref(), "oci://public.ecr.aws/karpenter/karpenter")

    def test_a_repo_url_naming_the_enclosing_namespace_gets_the_chart_appended(self):
        u = self.unit("oci://ghcr.io/nanohype/charts", "operator")
        self.assertEqual(u.oci_ref(), "oci://ghcr.io/nanohype/charts/operator")

    def test_an_https_repo_is_not_an_oci_one(self):
        self.assertFalse(self.unit("https://kyverno.github.io/kyverno", "kyverno").is_oci)
        self.assertTrue(self.unit("oci://ghcr.io/x/y", "y").is_oci)

    def test_an_oci_chart_is_fetched_from_its_reference(self):
        u = self.unit("oci://ghcr.io/nanohype/charts", "operator")
        self.assertEqual(u.source, "oci://ghcr.io/nanohype/charts/operator")

    def test_an_https_chart_is_fetched_from_its_repository(self):
        u = self.unit("https://kyverno.github.io/kyverno", "kyverno")
        self.assertEqual(u.source, "https://kyverno.github.io/kyverno")


class RecognisingATemplatedField(unittest.TestCase):
    """A templated `chart` is what says an appset renders many units, not one."""

    def test_a_go_template_is_a_template(self):
        self.assertTrue(gate._is_template("{{ .chart }}"))
        self.assertTrue(gate._is_template('{{ index .metadata.labels "environment" }}'))

    def test_a_literal_is_not(self):
        self.assertFalse(gate._is_template("kyverno"))
        self.assertFalse(gate._is_template("3.8.2"))

    def test_a_non_string_is_not(self):
        for value in (None, 3.82, ["{{ .x }}"], {"a": "{{ .x }}"}):
            with self.subTest(value=value):
                self.assertFalse(gate._is_template(value))


class FindingTheChartSource(unittest.TestCase):
    """Multi-source appsets carry a `$values` ref alongside the chart."""

    def test_the_source_carrying_a_chart_key_is_returned(self):
        values_ref = {"repoURL": "{{ .repo }}", "ref": "values"}
        chart = {"repoURL": "https://x", "chart": "loki", "targetRevision": "1"}
        self.assertIs(gate._chart_source([values_ref, chart]), chart)

    def test_an_appset_with_no_chart_source_is_not_ours(self):
        """Kustomize, git-sourced and local-chart appsets render elsewhere."""
        self.assertIsNone(gate._chart_source([{"repoURL": "https://x", "path": "p"}]))

    def test_a_non_mapping_source_is_skipped_rather_than_read(self):
        chart = {"repoURL": "https://x", "chart": "loki"}
        self.assertIs(gate._chart_source(["not-a-mapping", chart]), chart)


class SynthesisingChartParameters(unittest.TestCase):
    """ArgoCD injects the real per-cluster value; the render needs a valid one."""

    def test_a_templated_parameter_takes_its_synthetic_value(self):
        params = gate._synth_params(
            {"parameters": [{"name": "clusterName", "value": "{{ .name }}"}]}
        )
        self.assertEqual(params, [("clusterName", "ci-cluster")])

    def test_a_templated_parameter_with_no_synthetic_value_takes_a_placeholder(self):
        params = gate._synth_params({"parameters": [{"name": "someOther", "value": "{{ .x }}"}]})
        self.assertEqual(params, [("someOther", "ci")])

    def test_a_literal_parameter_is_passed_through(self):
        params = gate._synth_params({"parameters": [{"name": "replicaCount", "value": 3}]})
        self.assertEqual(params, [("replicaCount", "3")])

    def test_a_valueless_parameter_takes_a_synthetic_value(self):
        params = gate._synth_params({"parameters": [{"name": "vpcId"}]})
        self.assertEqual(params, [("vpcId", "vpc-00000000000000000")])

    def test_a_nameless_parameter_is_dropped(self):
        self.assertEqual(gate._synth_params({"parameters": [{"value": "x"}]}), [])

    def test_no_parameters_block_yields_none(self):
        self.assertEqual(gate._synth_params({}), [])
        self.assertEqual(gate._synth_params({"parameters": None}), [])


class TheAddonPathFromValueFiles(unittest.TestCase):
    """A single-source appset states its addon directory only in `valueFiles`."""

    def test_the_base_values_path_is_extracted(self):
        helm = {
            "valueFiles": [
                "$values/addons/observability/loki/values.yaml",
                "$values/addons/observability/loki/values-production.yaml",
            ]
        }
        self.assertEqual(gate._path_from_valuefiles(helm), "addons/observability/loki")

    def test_a_per_environment_file_alone_does_not_supply_the_path(self):
        """Matching it would yield a directory that ends in the environment name."""
        helm = {"valueFiles": ["$values/addons/x/y/values-production.yaml"]}
        self.assertIsNone(gate._path_from_valuefiles(helm))

    def test_no_value_files_yields_nothing(self):
        self.assertIsNone(gate._path_from_valuefiles({}))
        self.assertIsNone(gate._path_from_valuefiles({"valueFiles": None}))


class WhatARenderIsHanded(unittest.TestCase):
    """helm renders the fetched archive, never a registry reference.

    A reference would put helm back on the network, where a 429 arrives as a
    line of text with the wait the registry asked for dropped.
    """

    def render(
        self,
        env_files=("values.yaml", "values-staging.yaml"),
        env="staging",
        path="addons/x/y",
        returncode=0,
        stderr="",
        stdout="",
        skip_crds=False,
        objects=None,
        release="karpenter",
        release_refused="",
    ):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = pathlib.Path(tmp.name)
        unit_dir = root / "addons" / "x" / "y"
        unit_dir.mkdir(parents=True)
        for name in env_files:
            (unit_dir / name).write_text("{}\n")
        unit = gate.Unit(
            appset="a.yaml",
            chart="karpenter",
            version="1.15.1",
            repo="oci://public.ecr.aws/karpenter/karpenter",
            path=path,
            params=[("clusterName", "ci-cluster")],
            namespace="kube-system",
            skip_crds=skip_crds,
            release=release,
            release_refused=release_refused,
        )
        archive = root / "karpenter-1.15.1.tgz"
        ran = mock.Mock(return_value=mock.Mock(returncode=returncode, stdout=stdout, stderr=stderr))
        fetch = mock.Mock(return_value=archive)
        with (
            mock.patch.object(gate, "REPO_ROOT", root),
            mock.patch.object(gate.gatelib, "chart_archive_or_exit", fetch),
            mock.patch.object(gate.gatelib.subprocess, "run", ran),
        ):
            result = gate.render(unit, env, objects)
        return result, fetch, ran, archive, unit_dir

    def test_the_archive_is_fetched_from_the_unit_source_and_rendered(self):
        result, fetch, ran, archive, unit_dir = self.render()
        self.assertEqual(result, (True, "rendered"))
        fetch.assert_called_once_with(
            "oci://public.ecr.aws/karpenter/karpenter", "karpenter", "1.15.1"
        )
        cmd = ran.call_args.args[0]
        self.assertEqual(cmd[:4], ["helm", "template", "karpenter", str(archive)])
        self.assertNotIn("--version", cmd)
        self.assertFalse(any(str(a).startswith("oci://") for a in cmd))
        self.assertEqual(
            cmd[4:],
            [
                "--namespace",
                "kube-system",
                "--include-crds",
                "--set",
                "clusterName=ci-cluster",
                "-f",
                str(unit_dir / "values.yaml"),
                "-f",
                str(unit_dir / "values-staging.yaml"),
            ],
        )

    def test_an_environment_with_no_delta_fetches_nothing(self):
        result, fetch, ran, _, _ = self.render(env_files=("values.yaml",))
        self.assertEqual(result, (True, "no env delta"))
        fetch.assert_not_called()
        ran.assert_not_called()

    def test_a_path_that_is_not_there_fails_rather_than_skipping(self):
        """An element pointing at nothing would otherwise leave the fleet one
        unit short with every render green."""
        result, fetch, ran, _, _ = self.render(path="addons/x/typo")
        self.assertFalse(result[0])
        self.assertIn("path 'addons/x/typo' does not exist", result[1])
        fetch.assert_not_called()
        ran.assert_not_called()

    def test_a_render_helm_refuses_fails_with_what_helm_said(self):
        result, _, _, _, _ = self.render(
            returncode=1, stderr="Error: values don't meet the schema\n"
        )
        self.assertEqual(result, (False, "Error: values don't meet the schema"))

    def test_a_source_that_skips_crds_is_rendered_without_them(self):
        """skipCrds is the one way an ArgoCD Helm source leaves crds/ out."""
        _, _, ran, _, _ = self.render(skip_crds=True)
        self.assertNotIn("--include-crds", ran.call_args.args[0])

    def test_the_cluster_scoped_objects_a_render_produces_are_recorded(self):
        objects: dict[str, set[str]] = {}
        stdout = (
            "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n"
            "metadata:\n  name: nodepools.karpenter.sh\n---\n"
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"
        )
        result, _, _, _, _ = self.render(stdout=stdout, objects=objects)
        self.assertEqual(result, (True, "rendered"))
        self.assertEqual(
            objects, {"CustomResourceDefinition/nodepools.karpenter.sh": {"a.yaml addons/x/y"}}
        )

    def test_a_render_that_is_not_yaml_fails_rather_than_counting_nothing(self):
        result, _, _, _, _ = self.render(stdout="a: [unclosed\n", objects={})
        self.assertFalse(result[0])
        self.assertIn("not YAML", result[1])

    def test_the_chart_renders_under_the_release_argo_cd_names(self):
        """A chart builds its names and its instance label from the release, so
        a render under the chart's own name carries names no cluster runs."""
        result, _, ran, archive, _ = self.render(release="node-autoscaler")
        self.assertEqual(result, (True, "rendered"))
        self.assertEqual(
            ran.call_args.args[0][:4], ["helm", "template", "node-autoscaler", str(archive)]
        )

    def test_a_unit_whose_release_cannot_be_read_is_refused_before_anything_is_fetched(self):
        result, fetch, ran, _, _ = self.render(release="", release_refused="the reason")
        self.assertEqual(
            result,
            (
                False,
                "a.yaml addons/x/y cannot be rendered under the release Argo CD gives it: "
                "the reason",
            ),
        )
        fetch.assert_not_called()
        ran.assert_not_called()

    def test_a_unit_built_without_a_release_is_refused_the_same_way(self):
        result, fetch, ran, _, _ = self.render(release="")
        self.assertEqual(
            result,
            (
                False,
                "a.yaml addons/x/y cannot be rendered under the release Argo CD gives it: "
                "it carries no release name",
            ),
        )
        fetch.assert_not_called()
        ran.assert_not_called()


def discovered(source_helm):
    """The units discover() reads out of one matrix appset."""
    doc = appset(
        [
            {
                "repoURL": "{{ .chartRepo }}",
                "chart": "{{ .chart }}",
                "targetRevision": "{{ .chartVersion }}",
                "helm": source_helm,
            }
        ],
        generators=[
            {
                "list": {
                    "elements": [
                        {
                            "chart": "gateway-helm",
                            "chartVersion": "1.10.0",
                            "chartRepo": "oci://docker.io/envoyproxy/gateway-helm",
                            "path": "addons/x/eg",
                            "namespace": "ns",
                        }
                    ]
                }
            }
        ],
    )
    with tempfile.TemporaryDirectory() as tmp:
        (pathlib.Path(tmp) / "a.yaml").write_text(yaml.safe_dump(doc))
        with mock.patch.object(gate, "APPSET_DIR", pathlib.Path(tmp)):
            return gate.discover()


class RenderingCRDsTheWayArgoCDDoes(unittest.TestCase):
    """ArgoCD passes --include-crds unless the source sets skipCrds: true."""

    def test_a_source_with_skip_crds_is_discovered_as_skipping_them(self):
        self.assertTrue(discovered({"skipCrds": True})[0].skip_crds)

    def test_a_source_without_it_includes_them(self):
        self.assertFalse(discovered({})[0].skip_crds)
        self.assertFalse(
            discovered({"skipCrds": "true"})[0].skip_crds,
            "only a boolean true is honoured, as ArgoCD's field is a bool",
        )

    def test_only_cluster_scoped_objects_are_keyed(self):
        stream = "\n---\n".join(
            [
                "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n"
                "metadata:\n  name: a.example.io",
                "apiVersion: example.io/v1\nkind: CustomResourceDefinition\n"
                "metadata:\n  name: not-a-crd.example.io",
                "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {}",
                "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\n"
                "metadata:\n  name: safe-upgrades.gateway.networking.k8s.io",
                "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\n"
                "metadata:\n  name: viewer",
                "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n"
                "metadata:\n  name: namespaced",
                "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: ns",
                "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: b",
                "",
                "just a string",
            ]
        )
        self.assertEqual(
            gate.cluster_objects(stream),
            {
                "CustomResourceDefinition/a.example.io",
                "ValidatingAdmissionPolicy/safe-upgrades.gateway.networking.k8s.io",
                "ClusterRole/viewer",
                "Namespace/ns",
            },
        )

    def test_a_bare_equals_sign_reads_as_the_string_kubernetes_reads(self):
        """prometheus-operator-crds renders `- =` in an enum: YAML 1.1's value tag."""
        stream = (
            "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\n"
            "metadata:\n  name: probes.monitoring.coreos.com\n"
            "spec:\n  enum:\n  - =\n  - '!='\n"
        )
        self.assertEqual(
            gate.cluster_objects(stream), {"CustomResourceDefinition/probes.monitoring.coreos.com"}
        )
        self.assertFalse(
            yaml.SafeLoader.yaml_constructors.get("tag:yaml.org,2002:value") is gate._value_scalar,
            "the module-wide SafeLoader is not this gate's to change",
        )


def crd(name):
    return f"CustomResourceDefinition/{name}"


class OneOwnerPerClusterScopedObject(unittest.TestCase):
    """A cluster-scoped object two Applications install is overwritten by each in turn."""

    def test_a_crd_one_unit_installs_is_fine(self):
        self.assertEqual(
            gate.object_ownership(
                {crd("backends.gateway.envoyproxy.io"): {"a.yaml addons/x/eg-crds"}}
            ),
            [],
        )

    def test_a_crd_two_units_install_is_a_finding(self):
        problems = gate.object_ownership(
            {
                crd("backends.gateway.envoyproxy.io"): {
                    "a.yaml addons/x/eg",
                    "a.yaml addons/x/eg-crds",
                }
            }
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("backends.gateway.envoyproxy.io is installed by 2", problems[0])

    def test_a_chart_rendering_into_the_gateway_api_group_has_a_second_owner(self):
        """gateway-api-crds is a directory source no render here sees, so the
        group is what names it — the shape gateway-helm's bundle took."""
        problems = gate.object_ownership(
            {crd("httproutes.gateway.networking.k8s.io"): {"a.yaml addons/x/eg"}}
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("gateway-api-crds.yaml", problems[0])

    def test_a_chart_rendering_the_safe_upgrades_policy_has_a_second_owner(self):
        """gateway-helm's bundle carried its own copy of the policy and binding,
        which skipCrds alone would not have dropped (they are templates)."""
        for kind in ("ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"):
            problems = gate.object_ownership(
                {f"{kind}/safe-upgrades.gateway.networking.k8s.io": {"a.yaml addons/x/eg"}}
            )
            self.assertEqual(len(problems), 1, kind)
            self.assertIn("gateway-api-crds.yaml", problems[0])

    def test_a_cluster_role_two_charts_render_is_a_finding(self):
        problems = gate.object_ownership(
            {"ClusterRole/viewer": {"a.yaml addons/x/one", "b.yaml addons/y/two"}}
        )
        self.assertEqual(len(problems), 1)

    def test_a_non_crd_named_like_a_gateway_api_crd_is_not_matched_by_group(self):
        self.assertEqual(
            gate.object_ownership(
                {"ClusterRole/httproutes.gateway.networking.k8s.io": {"a.yaml addons/x/one"}}
            ),
            [],
        )

    def test_a_chart_rendering_an_argo_workflows_crd_has_a_second_owner(self):
        problems = gate.object_ownership(
            {crd("workflows.argoproj.io"): {"a.yaml addons/x/argo-workflows"}}
        )
        self.assertEqual(len(problems), 1)
        self.assertIn("argo-workflows-crds.yaml", problems[0])

    def test_another_argoproj_crd_is_not_owned_by_the_workflows_directory(self):
        """argoproj.io is shared with argo-events and argo-rollouts, which install
        their own kinds in it."""
        self.assertEqual(
            gate.object_ownership({crd("rollouts.argoproj.io"): {"a.yaml addons/x/argo-rollouts"}}),
            [],
        )


class OwnersThatNeverShareACluster(unittest.TestCase):
    """Two Applications whose selectors exclude each other are not two owners."""

    TIERS = {
        "a.yaml addons/o/full": {"observability/tier": "full"},
        "b.yaml addons/o/floor": {"observability/tier": "floor"},
    }

    def test_mutually_exclusive_tiers_are_not_a_finding(self):
        """otel-gateway's full and floor tiers render the same ClusterRole."""
        self.assertEqual(
            gate.object_ownership(
                {"ClusterRole/otel-gateway": set(self.TIERS)}, selectors=self.TIERS
            ),
            [],
        )

    def test_a_third_owner_that_can_reach_either_tier_is_a_finding(self):
        owners = {"ClusterRole/otel-gateway": {*self.TIERS, "c.yaml addons/x/any"}}
        self.assertEqual(len(gate.object_ownership(owners, selectors=self.TIERS)), 1)

    def test_a_directory_owner_reaches_every_cluster(self):
        problems = gate.object_ownership(
            {crd("httproutes.gateway.networking.k8s.io"): {"a.yaml addons/o/full"}},
            selectors=self.TIERS,
        )
        self.assertEqual(len(problems), 1)

    def test_selectors_conflict_only_on_a_shared_label(self):
        self.assertTrue(gate.can_share_a_cluster({"a": "1"}, {"b": "2"}))
        self.assertTrue(gate.can_share_a_cluster({"a": "1"}, {"a": "1", "b": "2"}))
        self.assertFalse(gate.can_share_a_cluster({"a": "1"}, {"a": "2"}))

    def test_discovery_reads_matchlabels_from_a_matrix_clusters_generator(self):
        doc = appset(
            [
                {
                    "repoURL": "{{ .chartRepo }}",
                    "chart": "{{ .chart }}",
                    "targetRevision": "{{ .chartVersion }}",
                    "helm": {},
                }
            ],
            generators=[
                {
                    "matrix": {
                        "generators": [
                            {
                                "clusters": {
                                    "selector": {
                                        "matchLabels": {"eks-agent-platform/enabled": "true"},
                                        "matchExpressions": [
                                            {
                                                "key": "environment",
                                                "operator": "In",
                                                "values": ["staging"],
                                            }
                                        ],
                                    }
                                }
                            },
                            {
                                "list": {
                                    "elements": [
                                        {
                                            "chart": "gateway-helm",
                                            "chartVersion": "1.10.0",
                                            "chartRepo": "oci://docker.io/envoyproxy/gateway-helm",
                                            "path": "addons/x/eg",
                                        }
                                    ]
                                }
                            },
                        ]
                    }
                }
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "a.yaml").write_text(yaml.safe_dump(doc))
            with mock.patch.object(gate, "APPSET_DIR", pathlib.Path(tmp)):
                units = gate.discover()
        self.assertEqual(units[0].cluster_labels, {"eks-agent-platform/enabled": "true"})
        self.assertEqual(units[0].owner, "a.yaml addons/x/eg")


FULL = {"observability/tier": "full"}
FLOOR = {"observability/tier": "floor"}
TEMPLATED = [
    {
        "repoURL": "{{ .chartRepo }}",
        "chart": "{{ .chart }}",
        "targetRevision": "{{ .chartVersion }}",
        "helm": {},
    }
]
LITERAL = [
    {
        "repoURL": "https://charts.example",
        "chart": "c",
        "targetRevision": "1.0.0",
        "helm": {"valueFiles": ["$values/addons/x/c/values.yaml"]},
    }
]


def element(path: str) -> dict:
    return {
        "chart": path.rsplit("/", 1)[-1],
        "chartVersion": "1.0.0",
        "chartRepo": "https://charts.example",
        "path": path,
    }


def matrix(labels: dict[str, str], *elements: dict) -> dict:
    return {
        "matrix": {
            "generators": [
                {"clusters": {"selector": {"matchLabels": labels}}},
                {"list": {"elements": list(elements)}},
            ]
        }
    }


def clusters(labels: dict[str, str]) -> dict:
    return {"clusters": {"selector": {"matchLabels": labels}}}


class ApplicationName(unittest.TestCase):
    """The name an Application carries, which the sync-wave tables and the
    board placement gate both read through here."""

    def test_a_list_element_fills_in_the_fields_the_name_reads(self):
        fields = {"appName": "cert-manager", "env": "dev"}
        self.assertEqual(gate.application_name("a.yaml", "{{ .appName }}", fields), "cert-manager")
        self.assertEqual(
            gate.application_name("a.yaml", "{{- .appName -}}-{{.env}}", fields), "cert-manager-dev"
        )

    def test_a_literal_name_is_the_name(self):
        self.assertEqual(gate.application_name("addons-loki.yaml", "loki", {}), "loki")

    def test_a_name_read_from_anything_else_is_the_appsets(self):
        for template_name in ("portal-tenants-{{ .path.basename }}", "{{ .appName }}", None, ""):
            with self.subTest(template_name=template_name):
                self.assertEqual(
                    gate.application_name("portal-tenants.yaml", template_name, {}),
                    "portal-tenants",
                )


class TheReleaseArgoCDInstalls(unittest.TestCase):
    """A unit is named the release Argo CD installs: the source's
    helm.releaseName, else the Application's name, each filled in from the
    parameters the ApplicationSet controller hands the template."""

    def discover(self, helm, generators, metadata=None, sources=None):
        doc = appset(sources or [{**TEMPLATED[0], "helm": helm}], generators)
        if metadata is not None:
            doc["spec"]["template"]["metadata"] = metadata
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "a.yaml").write_text(yaml.safe_dump(doc))
            with mock.patch.object(gate, "APPSET_DIR", pathlib.Path(tmp)):
                return [(u.release, u.release_refused) for u in gate.discover()]

    def refused(self, raw, comes_to):
        return (
            "",
            f"its release name {raw!r} comes to {comes_to!r}, which reads more than its "
            f"list element's own fields, so it can name a different release on each cluster",
        )

    def test_a_release_name_reading_an_element_field_takes_its_value(self):
        el = {**element("addons/o/x"), "appName": "envoy-gateway"}
        self.assertEqual(
            self.discover({"releaseName": "{{ .appName }}"}, [matrix(FULL, el)]),
            [("envoy-gateway", "")],
        )

    def test_a_literal_release_name_is_taken_as_written(self):
        self.assertEqual(
            self.discover({"releaseName": "otel-gateway"}, [matrix(FULL, element("addons/o/x"))]),
            [("otel-gateway", "")],
        )

    def test_without_one_the_release_is_the_application_name(self):
        el = {**element("addons/o/x"), "appName": "loki"}
        self.assertEqual(
            self.discover({}, [matrix(FULL, el)], metadata={"name": "{{- .appName -}}"}),
            [("loki", "")],
        )

    def test_a_trim_marker_takes_the_white_space_beside_it_and_no_more(self):
        """text/template's `{{- ` and ` -}}`: a release named with them is the
        name the controller fills in, not one with the white space left in."""
        el = {**element("addons/o/x"), "appName": "loki", "prefix": "eks-"}
        for raw, release in (
            ("{{ .prefix }} {{- .appName -}} \n", "eks-loki"),
            ("{{ .prefix }}{{.appName}}", "eks-loki"),
            ("{{ .prefix }} {{ .appName }}", "eks- loki"),
        ):
            with self.subTest(raw=raw):
                self.assertEqual(
                    self.discover({"releaseName": raw}, [matrix(FULL, el)]), [(release, "")]
                )

    def test_a_template_naming_neither_is_refused(self):
        self.assertEqual(
            self.discover({}, [matrix(FULL, element("addons/o/x"))]),
            [("", "the template names neither a release nor an Application")],
        )

    def test_a_name_reading_anything_but_the_element_is_refused(self):
        el = {**element("addons/o/x"), "appName": "loki"}
        for raw in (
            "{{ .server }}",
            '{{ index .metadata.labels "environment" }}-loki',
            "{{ .appName | lower }}",
        ):
            with self.subTest(raw=raw):
                self.assertEqual(
                    self.discover({"releaseName": raw}, [matrix(FULL, el)]),
                    [self.refused(raw, raw)],
                )

    def test_an_element_field_that_is_itself_a_template_is_refused(self):
        """A matrix fills its second member in from the first's parameters, so
        an element can carry a cluster's name into the release."""
        el = {**element("addons/o/x"), "appName": "{{ .name }}-gateway"}
        self.assertEqual(
            self.discover({"releaseName": "{{ .appName }}"}, [matrix(FULL, el)]),
            [self.refused("{{ .appName }}", "{{ .name }}-gateway")],
        )

    def test_an_element_field_a_clusters_member_ahead_of_it_sets_is_the_clusters(self):
        """A matrix merges its second member's parameters under its first's, so
        an element's own `name` reaches the template only when its list leads."""
        el = {**element("addons/o/x"), "name": "mine"}
        clusters_first = matrix(FULL, el)
        list_first = {"matrix": {"generators": clusters_first["matrix"]["generators"][::-1]}}
        helm = {"releaseName": "{{ .name }}"}
        self.assertEqual(
            self.discover(helm, [clusters_first]), [self.refused("{{ .name }}", "{{ .name }}")]
        )
        self.assertEqual(self.discover(helm, [list_first]), [("mine", "")])

    def test_a_clusters_member_sets_values_only_when_it_lists_some(self):
        el = {**element("addons/o/x"), "values": "mine"}
        helm = {"releaseName": "{{ .values }}"}
        self.assertEqual(self.discover(helm, [matrix(FULL, el)]), [("mine", "")])
        listing = matrix(FULL, el)
        listing["matrix"]["generators"][0]["clusters"]["values"] = {"tier": "full"}
        self.assertEqual(
            self.discover(helm, [listing]), [self.refused("{{ .values }}", "{{ .values }}")]
        )

    def test_a_chart_pinned_on_the_source_reads_no_element(self):
        def pinned(release: str) -> list[dict]:
            values = ["$values/addons/x/c/values.yaml"]
            return [{**LITERAL[0], "helm": {"releaseName": release, "valueFiles": values}}]

        self.assertEqual(
            self.discover({}, [clusters(FULL)], sources=pinned("{{ .name }}")),
            [self.refused("{{ .name }}", "{{ .name }}")],
        )
        self.assertEqual(self.discover({}, [clusters(FULL)], sources=pinned("c")), [("c", "")])


class EachGeneratorPlacesItsOwn(unittest.TestCase):
    """An Application lands on the clusters its own generator selects, so each
    unit is placed by that generator and not by every generator in its file."""

    def discover(self, generators: list, sources: list = TEMPLATED) -> list:
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "a.yaml").write_text(yaml.safe_dump(appset(sources, generators)))
            with mock.patch.object(gate, "APPSET_DIR", pathlib.Path(tmp)):
                return gate.discover()

    def test_each_generator_carries_its_own_selector_and_elements(self):
        a, b = element("addons/o/full"), element("addons/o/floor")
        doc = appset(TEMPLATED, [matrix(FULL, a), matrix(FLOOR, b)])
        self.assertEqual(gate.generator_placements(doc), [(FULL, [a]), (FLOOR, [b])])

    def test_a_bare_clusters_generator_carries_no_elements(self):
        doc = appset(LITERAL, [clusters(FULL)])
        self.assertEqual(gate.generator_placements(doc), [(FULL, [])])

    def test_a_generator_carries_its_match_expressions_as_written(self):
        """Read whole for dashboard_roots, which decides what an entry means,
        and left out of the placements the share-a-cluster gates read."""
        hub = {"key": "environment", "operator": "NotIn", "values": ["hub"]}
        spokes = matrix(FULL, element("addons/o/x"))
        spokes["matrix"]["generators"][0]["clusters"]["selector"]["matchExpressions"] = [hub]
        odd = clusters(FLOOR)
        odd["clusters"]["selector"]["matchExpressions"] = "junk"
        doc = appset(TEMPLATED, [spokes, odd])
        self.assertEqual(
            gate.generators_of(doc),
            [
                gate.Generated(FULL, [hub], [element("addons/o/x")], gate.CLUSTER_PARAMS),
                gate.Generated(FLOOR, ["junk"], [], gate.CLUSTER_PARAMS),
            ],
        )
        self.assertEqual(
            gate.generator_placements(doc), [(FULL, [element("addons/o/x")]), (FLOOR, [])]
        )

    def test_a_generator_selecting_no_clusters_lands_anywhere(self):
        el = element("addons/o/x")
        doc = appset(TEMPLATED, [{"matrix": {"generators": [{"list": {"elements": [el]}}]}}])
        self.assertEqual(gate.generator_placements(doc), [({}, [el])])

    def test_what_is_not_a_generator_or_an_element_is_passed_over(self):
        el = element("addons/o/x")
        members = ["junk", {"list": {"elements": ["junk", el]}}]
        doc = appset(TEMPLATED, ["junk", {"matrix": {"generators": members}}])
        self.assertEqual(gate.generator_placements(doc), [({}, [el])])

    def test_each_unit_is_placed_by_the_generator_it_sits_in(self):
        units = self.discover(
            [matrix(FULL, element("addons/o/full")), matrix(FLOOR, element("addons/o/floor"))]
        )
        self.assertEqual(
            {u.path: u.cluster_labels for u in units},
            {"addons/o/full": FULL, "addons/o/floor": FLOOR},
        )

    def test_a_chart_deployed_through_generators_that_select_apart_is_refused(self):
        [unit] = self.discover([clusters(FULL), clusters(FLOOR)], LITERAL)
        self.assertEqual(unit.cluster_labels, {})
        self.assertEqual(
            unit.placement_refused,
            "a.yaml addons/x/c is deployed through generators that select different "
            "clusters (observability/tier=full | observability/tier=floor), and a source "
            "here is placed by one selector. Read as any one of them, it would hide the "
            "clusters the others reach.",
        )

    def test_an_element_listed_under_two_generators_that_select_apart_is_refused(self):
        el = element("addons/o/x")
        [unit] = self.discover([matrix(FULL, el), matrix({}, el)])
        self.assertIn("a.yaml addons/o/x is deployed through generators", unit.placement_refused)
        self.assertIn("(observability/tier=full | every cluster)", unit.placement_refused)

    def test_an_element_listed_under_two_generators_that_select_alike_is_one_unit(self):
        """Two units would put its budgets in the budget gate twice, covering
        every pod they select twice over."""
        el = element("addons/o/x")
        units = self.discover([matrix(FULL, el), matrix(FULL, el)])
        self.assertEqual(
            [(u.path, u.cluster_labels, u.placement_refused) for u in units],
            [("addons/o/x", FULL, "")],
        )

    def test_two_elements_naming_one_path_stay_two_units(self):
        """Releases into two namespaces are two Applications, whatever path they share."""
        a = {**element("addons/o/x"), "namespace": "a"}
        b = {**element("addons/o/x"), "namespace": "b"}
        units = self.discover([matrix(FULL, a), matrix(FULL, b)])
        self.assertEqual(
            [(u.namespace, u.placement_refused) for u in units], [("a", ""), ("b", "")]
        )

    def test_the_secret_type_marker_narrows_nothing(self):
        """Every cluster Secret carries it, so naming it narrows nothing: the
        marker alone reads as every cluster."""
        marker = {"argocd.argoproj.io/secret-type": "cluster"}
        a = element("addons/o/x")
        doc = appset(TEMPLATED, [matrix({**marker, **FULL}, a)])
        self.assertEqual(gate.generator_placements(doc), [(FULL, [a])])
        [unit] = self.discover([matrix(marker, a), matrix({}, a)])
        self.assertEqual((unit.cluster_labels, unit.placement_refused), ({}, ""))

    def test_a_secret_type_other_than_cluster_is_kept(self):
        """Only the cluster marker narrows nothing. Another secret-type selects
        Secrets that are not clusters, so it stays in the selector."""
        other = {"argocd.argoproj.io/secret-type": "repository"}
        a = element("addons/o/x")
        doc = appset(TEMPLATED, [matrix(other, a)])
        self.assertEqual(gate.generator_placements(doc), [(other, [a])])

    def test_a_listing_that_differs_in_version_is_another_unit(self):
        """Listed again means the same in everything but where it lands. One with
        another chartVersion is another Application, whatever path it names."""
        a = element("addons/o/x")
        b = {**a, "chartVersion": "2.0.0"}
        units = self.discover([matrix(FULL, a), matrix(FULL, b)])
        self.assertEqual(
            [(u.path, u.version) for u in units], [("addons/o/x", "1.0.0"), ("addons/o/x", "2.0.0")]
        )

    def test_generators_that_select_alike_place_one_unit_by_their_selector(self):
        units = self.discover([clusters(FULL), clusters(FULL)], LITERAL)
        self.assertEqual([u.cluster_labels for u in units], [FULL])

    def test_no_generator_at_all_reads_as_anywhere(self):
        self.assertEqual(gate.one_placement("a.yaml addons/x/c", []), gate.Placement({}))


class DirectoryOwnershipRecords(unittest.TestCase):
    """A directory owner is recorded against the source it was read from."""

    def write(self, tmp, name, source):
        doc = {"spec": {"template": {"spec": {"source": source}}}}
        (pathlib.Path(tmp) / name).write_text(yaml.safe_dump(doc))

    def owner(self, **kw):
        base = {
            "appset": "d.yaml",
            "source": ("https://github.com/o/r", "v1.0.0", "crds"),
            "crd_groups": ("x.example.io",),
        }
        base.update(kw)
        return gate.DirectoryOwner(**base)

    def test_the_committed_records_match_their_applicationsets(self):
        self.assertEqual(gate.directory_owner_drift(), [])

    def test_a_matching_record_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.write(
                tmp,
                "d.yaml",
                {"repoURL": "https://github.com/o/r", "targetRevision": "v1.0.0", "path": "crds"},
            )
            self.assertEqual(gate.directory_owner_drift((self.owner(),), pathlib.Path(tmp)), [])

    def test_a_moved_pin_or_channel_is_a_finding(self):
        for changed in ({"targetRevision": "v1.1.0"}, {"path": "crds-experimental"}):
            src = {
                "repoURL": "https://github.com/o/r",
                "targetRevision": "v1.0.0",
                "path": "crds",
                **changed,
            }
            with tempfile.TemporaryDirectory() as tmp:
                self.write(tmp, "d.yaml", src)
                problems = gate.directory_owner_drift((self.owner(),), pathlib.Path(tmp))
            self.assertEqual(len(problems), 1, changed)
            self.assertIn("DIRECTORY_OWNERS", problems[0])

    def test_a_missing_applicationset_is_a_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            problems = gate.directory_owner_drift((self.owner(),), pathlib.Path(tmp))
        self.assertIn("no such", problems[0])

    def test_an_applicationset_without_a_single_source_is_a_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            (pathlib.Path(tmp) / "d.yaml").write_text("spec: {}\n")
            problems = gate.directory_owner_drift((self.owner(),), pathlib.Path(tmp))
        self.assertEqual(len(problems), 1)


class FetchingTheChartCache(unittest.TestCase):
    """--fetch fills the cache every rendering job reads, and only with pins."""

    def unit(self, chart, repo):
        return gate.Unit(
            appset="a.yaml", chart=chart, version="1.0.0", repo=repo, path=f"addons/x/{chart}"
        )

    def fetch(self, units, skip=None):
        fetched, pruned = [], []

        def archive(source, chart, version):
            fetched.append((source, chart, version))
            return pathlib.Path(f"/cache/{chart}-{version}.tgz")

        def prune(keep):
            pruned.append(set(keep))
            return 3

        with (
            mock.patch.object(gate.gatelib, "chart_archive_or_exit", archive),
            mock.patch.object(gate.registry, "prune_archives", prune),
            mock.patch.dict(gate.SKIP_CHARTS, skip or {}, clear=True),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            rc = gate.fetch_all(units)
        return rc, fetched, pruned, out.getvalue()

    def test_every_pinned_chart_is_fetched_from_its_source(self):
        rc, fetched, pruned, out = self.fetch(
            [
                self.unit("operator", "oci://ghcr.io/nanohype/charts"),
                self.unit("kyverno", "https://kyverno.github.io/kyverno"),
            ]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(
            fetched,
            [
                ("oci://ghcr.io/nanohype/charts/operator", "operator", "1.0.0"),
                ("https://kyverno.github.io/kyverno", "kyverno", "1.0.0"),
            ],
        )
        self.assertEqual(
            pruned,
            [{pathlib.Path("/cache/operator-1.0.0.tgz"), pathlib.Path("/cache/kyverno-1.0.0.tgz")}],
        )
        self.assertIn("removed 3 cached file(s) no pin names", out)

    def test_a_skipped_chart_is_neither_fetched_nor_kept(self):
        rc, fetched, pruned, _ = self.fetch(
            [
                self.unit("kyverno", "https://kyverno.github.io/kyverno"),
                self.unit("private", "https://charts.private.example"),
            ],
            skip={"private": "needs credentials"},
        )
        self.assertEqual(rc, 0)
        self.assertEqual([c for _, c, _ in fetched], ["kyverno"])
        self.assertEqual(pruned, [{pathlib.Path("/cache/kyverno-1.0.0.tgz")}])

    def test_nothing_to_fetch_cannot_run_and_prunes_nothing(self):
        rc, fetched, pruned, out = self.fetch([])
        self.assertEqual(rc, gate.gatelib.CANNOT_RUN)
        self.assertEqual((fetched, pruned), ([], []))
        self.assertIn("Cannot run", out)


class FetchingOverTheRegistryClient(unittest.TestCase):
    """--fetch over registry.py itself, with only the transport and the cache scripted.

    FetchingTheChartCache holds what fetch_all asks for. This holds what lands
    on disk when the real client answers it: each pinned archive and its digest
    record under archive_path's naming, nothing a pin does not name, and a
    second run that reads every archive back from the cache.
    """

    REPO = "https://charts.example/stable"
    OCI = ("ghcr.example", "org/charts/operator")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.cache = pathlib.Path(tmp.name)
        self.archive = b"kyverno-archive"
        self.oci = fake.OciRegistry(
            *self.OCI,
            "1.0.0",
            {"name": "operator", "version": "1.0.0"},
            content=b"operator-archive",
        )
        self.urls: list[str] = []
        for patch in (
            mock.patch.object(gate.registry, "CHART_CACHE", self.cache),
            mock.patch.dict(gate.registry._INDEXES, clear=True),
            mock.patch.dict(
                gate.registry.http_get.__kwdefaults__,
                {"urlopen": self.urlopen, "sleep": self.fail_on_wait},
            ),
            mock.patch.dict(gate.SKIP_CHARTS, clear=True),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def fail_on_wait(self, seconds):
        self.fail(f"the client waited {seconds}s on a registry that never rate-limits")

    def index(self) -> bytes:
        return yaml.safe_dump(
            {
                "apiVersion": "v1",
                "entries": {
                    "kyverno": [
                        {
                            "version": "1.0.0",
                            "urls": ["kyverno-1.0.0.tgz"],
                            "digest": hashlib.sha256(self.archive).hexdigest(),
                        }
                    ]
                },
            }
        ).encode()

    def urlopen(self, req, timeout=None):
        url = req.full_url
        self.urls.append(url)
        if url == f"{self.REPO}/index.yaml":
            answer = self.index()
        elif url == f"{self.REPO}/kyverno-1.0.0.tgz":
            answer = self.archive
        else:
            answer = self.oci(req)
        if isinstance(answer, BaseException):
            raise answer
        return fake.served(answer)

    def units(self):
        return [
            gate.Unit(
                appset="a.yaml",
                chart="kyverno",
                version="1.0.0",
                repo=self.REPO,
                path="addons/x/kyverno",
            ),
            gate.Unit(
                appset="b.yaml",
                chart="operator",
                version="1.0.0",
                repo=f"oci://{self.OCI[0]}/org/charts",
                path="addons/x/operator",
            ),
        ]

    def fetch(self):
        """One --fetch run. Each is its own process, so no index outlives it."""
        gate.registry._INDEXES.clear()
        self.urls.clear()
        with (
            contextlib.redirect_stdout(io.StringIO()) as out,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            rc = gate.fetch_all(self.units())
        return rc, out.getvalue()

    def on_disk(self):
        return sorted(str(p.relative_to(self.cache)) for p in self.cache.rglob("*") if p.is_file())

    def test_the_pinned_archives_and_their_records_are_what_the_cache_holds(self):
        stale = gate.registry.archive_path(self.REPO, "kyverno", "0.9.0")
        stale.parent.mkdir(parents=True)
        stale.write_bytes(b"old")
        gate.registry.digest_path(stale).write_text(hashlib.sha256(b"old").hexdigest())
        (stale.parent / ".kyverno-1.0.0.tgz.4242").write_bytes(b"cut off")

        rc, out = self.fetch()

        self.assertEqual(rc, 0, out)
        kept = [gate.registry.archive_path(u.source, u.chart, u.version) for u in self.units()]
        self.assertEqual(
            self.on_disk(),
            sorted(
                str(p.relative_to(self.cache))
                for k in kept
                for p in (k, gate.registry.digest_path(k))
            ),
        )
        self.assertEqual(kept[0].read_bytes(), self.archive)
        self.assertEqual(kept[1].read_bytes(), b"operator-archive")
        for k in kept:
            self.assertEqual(
                gate.registry.digest_path(k).read_text(), hashlib.sha256(k.read_bytes()).hexdigest()
            )
        self.assertIn("Fetched 2 pinned chart archive(s)", out)
        self.assertIn("removed 3 cached file(s) no pin names", out)

    def test_a_second_run_reads_every_archive_from_the_cache(self):
        self.assertEqual(self.fetch()[0], 0)
        rc, out = self.fetch()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.urls, [])
        self.assertIn("removed 0 cached file(s)", out)

    def test_an_archive_changed_in_the_cache_is_fetched_again(self):
        self.assertEqual(self.fetch()[0], 0)
        kyverno = gate.registry.archive_path(self.REPO, "kyverno", "1.0.0")
        kyverno.write_bytes(b"truncated")
        rc, out = self.fetch()
        self.assertEqual(rc, 0, out)
        self.assertEqual(self.urls, [f"{self.REPO}/index.yaml", f"{self.REPO}/kyverno-1.0.0.tgz"])
        self.assertEqual(kyverno.read_bytes(), self.archive)


class ExpiredSkips(unittest.TestCase):
    """A skip whose chart an anonymous fetch reaches is reported; one it cannot reach stays."""

    def unit(self, chart):
        return gate.Unit(
            appset="a.yaml",
            chart=chart,
            version="1.0.0",
            repo="https://charts.example",
            path=f"addons/x/{chart}",
        )

    def stale(self, units, skip, unreachable=()):
        asked = []
        self.handed: list[tuple[pathlib.Path, dict, bool]] = []

        def archive(source, chart, version, *, cache, credentials):
            asked.append(chart)
            self.handed.append((cache, credentials, cache.is_dir()))
            if chart in unreachable:
                raise gate.registry.ChartUnavailable("HTTP 401", answered=False)
            return cache / f"{chart}-{version}.tgz"

        with (
            mock.patch.object(gate.registry, "chart_archive", archive),
            mock.patch.dict(gate.SKIP_CHARTS, skip, clear=True),
        ):
            return gate.stale_skips(units), asked

    def test_the_fetch_is_handed_no_login_and_an_empty_cache_of_its_own(self):
        """Deleted once it returns, so an archive it fetched is not one the next
        fetch, of this chart or any other, finds waiting."""
        self.stale([self.unit("a"), self.unit("b")], {"a": "x", "b": "y"}, unreachable={"b"})
        self.assertEqual([credentials for _, credentials, _ in self.handed], [{}, {}])
        caches = [cache for cache, _, _ in self.handed]
        self.assertEqual([existed for _, _, existed in self.handed], [True, True])
        self.assertNotIn(gate.registry.CHART_CACHE, caches)
        self.assertEqual([cache.exists() for cache in caches], [False, False])

    def test_a_skipped_chart_that_fetches_is_stale(self):
        stale, asked = self.stale([self.unit("private")], {"private": "needs credentials"})
        self.assertEqual(stale, [("private", "needs credentials")])
        self.assertEqual(asked, ["private"])

    def test_a_skipped_chart_that_still_cannot_be_fetched_stays(self):
        stale, _ = self.stale(
            [self.unit("private")], {"private": "needs credentials"}, unreachable={"private"}
        )
        self.assertEqual(stale, [])

    def test_a_chart_nothing_skips_is_not_asked_about(self):
        stale, asked = self.stale(
            [self.unit("kyverno"), self.unit("private")],
            {"private": "needs credentials"},
            unreachable={"private"},
        )
        self.assertEqual((stale, asked), ([], ["private"]))


class AnExpiredSkipIsAskedOfTheRegistryAnonymously(unittest.TestCase):
    """End to end through the client. A chart only a login can fetch is not
    called fetchable for a login stored where the gate runs, nor for an archive
    an earlier fetch left in the chart cache: a run for a fork's pull request
    has neither."""

    HOST = "registry.example"
    LOGIN = "bG9naW4="

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name)
        config = self.root / "docker"
        config.mkdir()
        (config / "config.json").write_text(
            json.dumps({"auths": {self.HOST: {"auth": self.LOGIN}}})
        )
        self.oci = fake.OciRegistry(
            self.HOST,
            "org/charts/private",
            "1.0.0",
            {"name": "private"},
            content=b"private-archive",
            realm=f"https://{self.HOST}/token",
        )
        self.anonymous_served = False
        self.unit = gate.Unit(
            appset="a.yaml",
            chart="private",
            version="1.0.0",
            repo=f"oci://{self.HOST}/org/charts",
            path="addons/x/private",
        )
        for patch in (
            mock.patch.object(gate.registry, "CHART_CACHE", self.root / "cache"),
            mock.patch.dict(os.environ, {"DOCKER_CONFIG": str(config)}),
            mock.patch.object(gate.registry, "_REFUSED_LOGINS", set[str]()),
            mock.patch.object(gate.registry, "_SAID", set[str]()),
            mock.patch.dict(gate.registry.http_get.__kwdefaults__, {"urlopen": self.urlopen}),
            mock.patch.dict(gate.SKIP_CHARTS, {"private": "needs a login"}, clear=True),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def urlopen(self, req, timeout=None):
        """The fake registry, its realm issuing a token to the stored login alone
        unless anonymous_served says otherwise."""
        asked_anonymously = fake.auth(req) != f"Basic {self.LOGIN}"
        if (
            req.full_url.startswith(f"https://{self.HOST}/token?")
            and asked_anonymously
            and not self.anonymous_served
        ):
            raise fake.http_error(req.full_url, 401)
        answer = self.oci(req)
        if isinstance(answer, BaseException):
            raise answer
        return fake.served(answer)

    def fetch_with_the_stored_login(self, cache=None):
        """What the client fetches holding the login, to show it does fetch."""
        with contextlib.redirect_stderr(io.StringIO()):
            return gate.registry.chart_archive(self.unit.source, "private", "1.0.0", cache=cache)

    def test_a_chart_only_the_stored_login_fetches_is_no_stale_skip(self):
        fetched = self.fetch_with_the_stored_login(self.root / "elsewhere")
        self.assertEqual(fetched.read_bytes(), b"private-archive")
        self.assertEqual(gate.stale_skips([self.unit]), [])

    def test_an_archive_left_in_the_chart_cache_is_no_stale_skip(self):
        kept = self.fetch_with_the_stored_login()
        self.assertTrue(kept.is_relative_to(self.root / "cache"), kept)
        self.assertEqual(gate.stale_skips([self.unit]), [])

    def test_a_chart_an_anonymous_client_fetches_is_a_stale_skip(self):
        self.anonymous_served = True
        self.assertEqual(gate.stale_skips([self.unit]), [("private", "needs a login")])


class TheDiscoveredCorpus(unittest.TestCase):
    """Every unit three gates share comes from here."""

    # render-addons.py's Units. The gate is loaded by path, so its types are not
    # importable here.
    units: list[Any]

    @classmethod
    def setUpClass(cls):
        cls.units = gate.discover()

    def test_every_appset_declaring_a_chart_contributes_a_unit(self):
        """Non-emptiness is not a floor: one unit satisfies it, and the omission
        this walk can produce is partial rather than total.

        Derived per file rather than counted, so the assertion holds as the
        catalog grows and fails on the appset that stops being seen.
        """
        contributing = {u.appset for u in self.units}
        missed = []
        for path in sorted(gate.APPSET_DIR.glob("*.yaml")):
            doc = yaml.safe_load(path.read_text())
            if not doc or doc.get("kind") != "ApplicationSet":
                continue
            spec = doc.get("spec") or {}
            sources = ((spec.get("template") or {}).get("spec") or {}).get("sources") or []
            if gate._chart_source(sources) is None:
                continue  # kustomize / git-sourced — not this gate's corpus
            if path.name not in contributing:
                missed.append(path.name)
        self.assertEqual(
            missed,
            [],
            "these ApplicationSets pin a Helm chart and produced no "
            "render unit, so this gate and the two importing its "
            "discover() never examine them",
        )

    def test_every_matrix_element_pinning_a_chart_becomes_a_unit(self):
        """A matrix appset contributes one unit per list element, and dropping
        one is the shape that leaves the other gates' counts looking whole."""
        for path in sorted(gate.APPSET_DIR.glob("*.yaml")):
            doc = yaml.safe_load(path.read_text())
            if not doc or doc.get("kind") != "ApplicationSet":
                continue
            spec = doc.get("spec") or {}
            sources = ((spec.get("template") or {}).get("spec") or {}).get("sources") or []
            src = gate._chart_source(sources)
            if src is None or not gate._is_template(src.get("chart")):
                continue
            elements = [e for e in gate.gatelib.list_elements(doc) if "chart" in e]
            got = [u for u in self.units if u.appset == path.name]
            with self.subTest(appset=path.name):
                self.assertEqual(
                    sorted(u.chart for u in got),
                    sorted(str(e["chart"]) for e in elements),
                    "the units discovered for this appset are not its list "
                    "elements — an element was dropped from the corpus three "
                    "gates share",
                )

    def test_every_unit_names_a_directory_that_exists(self):
        """A typo in an element's `path` removes the addon from three gates."""
        for u in self.units:
            with self.subTest(unit=f"{u.appset}:{u.chart}"):
                self.assertTrue(
                    (gate.REPO_ROOT / u.path).is_dir(),
                    f"{u.appset} points {u.chart} at '{u.path}', which is not a directory",
                )

    def test_no_unit_carries_an_unrendered_template(self):
        for u in self.units:
            with self.subTest(unit=f"{u.appset}:{u.chart}"):
                for field in (u.chart, u.version, u.repo, u.path):
                    self.assertNotIn("{{", field)

    def test_every_unit_carries_a_version(self):
        for u in self.units:
            with self.subTest(unit=f"{u.appset}:{u.chart}"):
                self.assertTrue(u.version.strip())

    def test_units_are_unique_per_appset_and_chart(self):
        """Two units for one chart double-count the corpus the floor is read against."""
        seen = [(u.appset, u.chart, u.path) for u in self.units]
        self.assertEqual(len(seen), len(set(seen)))

    def test_every_skipped_chart_is_one_the_corpus_contains(self):
        """A skip naming a chart no appset pins excuses nothing and reads as care."""
        charts = {u.chart for u in self.units}
        for chart in gate.SKIP_CHARTS:
            with self.subTest(chart=chart):
                self.assertIn(chart, charts)


# A chart template rendering one namespaced object and one cluster-scoped one,
# the ClusterRole's name taken from the values so two charts can collide on it.
ADDON_TEMPLATE = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}
  namespace: {{ .Release.Namespace }}
data:
  replicas: {{ .Values.replicas | quote }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: {{ .Values.clusterRole }}
rules: []
"""

GADGET_CRD = yaml.safe_dump(
    {
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": "gadgets.fixture.example"},
        "spec": {
            "group": "fixture.example",
            "names": {"kind": "Gadget", "plural": "gadgets"},
            "scope": "Namespaced",
            "versions": [
                {
                    "name": "v1",
                    "served": True,
                    "storage": True,
                    "schema": {"openAPIV3Schema": {"type": "object"}},
                }
            ],
        },
    }
)


@unittest.skipUnless(HAS_HELM, "helm is not on PATH")
class TheGateRunWhole(unittest.TestCase):
    """main() over a fixture catalog: an HTTPS chart and an OCI one, each in its own env set.

    The tests above hold discovery, the render's arguments and the ownership
    rules apart. These hold the run: every unit is rendered once per environment
    it carries values for, through the chart the ApplicationSet pins, the
    cluster-scoped objects of every render are pooled for ownership, and each
    way a stage fails ends the run with the status that failure earns. The
    catalog's directory-source ApplicationSets are copied in, so the ownership
    records are checked against what they describe here too.
    """

    WIDGETS = "https://charts.example/widgets"
    GADGETS = ("registry.example", "charts/gadget")

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = pathlib.Path(tmp.name) / "tree"
        self.appsets = self.root / "applicationsets"
        self.appsets.mkdir(parents=True)
        for owner in gate.DIRECTORY_OWNERS:
            shutil.copy(gate.APPSET_DIR / owner.appset, self.appsets / owner.appset)
        self.write_appset(gadget_path="addons/demo/gadget")
        self.addon(
            "widget",
            {
                "values.yaml": "replicas: 1\n",
                "values-development.yaml": "replicas: 2\n",
                "values-production.yaml": "replicas: 3\n",
            },
        )
        self.addon(
            "gadget",
            {
                "values.yaml": "{}\n",
                "values-development.yaml": "{}\n",
                "values-staging.yaml": "{}\n",
                "values-hub.yaml": "{}\n",
            },
        )

        self.widgets = fake.ChartRepository(
            self.WIDGETS,
            {
                ("widget", "1.0.0"): fake.chart_archive(
                    "widget",
                    "1.0.0",
                    {"addon.yaml": ADDON_TEMPLATE},
                    values="replicas: 1\nclusterRole: widget\n",
                )
            },
        )
        self.gadgets = fake.OciRegistry(
            *self.GADGETS,
            "2.0.0",
            {"name": "gadget", "version": "2.0.0"},
            content=fake.chart_archive(
                "gadget",
                "2.0.0",
                {"addon.yaml": ADDON_TEMPLATE},
                values="replicas: 1\nclusterRole: gadget\n",
                crds={"gadgets.yaml": GADGET_CRD},
            ),
        )
        self.cache = pathlib.Path(tmp.name) / "cache"
        self.hosts = fake.serve(
            self,
            gate.registry,
            {
                self.WIDGETS: self.widgets,
                f"https://{self.GADGETS[0]}/v2/{self.GADGETS[1]}/": self.gadgets,
                fake.OciRegistry.REALM: self.gadgets,
            },
            self.cache,
        )
        for patch in (
            mock.patch.object(gate, "REPO_ROOT", self.root),
            mock.patch.object(gate, "APPSET_DIR", self.appsets),
            mock.patch.object(gate, "MIN_COMBINATIONS", 5),
            mock.patch.dict(gate.SKIP_CHARTS, clear=True),
        ):
            patch.start()
            self.addCleanup(patch.stop)

    def write_appset(self, *, gadget_path, widget_also_on=None):
        elements = [
            {
                "appName": "widget",
                "chart": "widget",
                "chartRepo": self.WIDGETS,
                "chartVersion": "1.0.0",
                "path": "addons/demo/widget",
                "namespace": "widget",
            },
            {
                "appName": "gadget",
                "chart": "gadget",
                "chartRepo": f"oci://{self.GADGETS[0]}/charts",
                "chartVersion": "2.0.0",
                "path": gadget_path,
                "namespace": "gadget",
            },
        ]
        sources = [
            {
                "repoURL": "{{ .chartRepo }}",
                "chart": "{{ .chart }}",
                "targetRevision": "{{ .chartVersion }}",
                "helm": {
                    "releaseName": "{{ .appName }}",
                    "valueFiles": ["$values/{{ .path }}/values.yaml"],
                },
            },
            {"repoURL": "https://git.example/eks-gitops", "ref": "values"},
        ]
        generators = [
            {
                "matrix": {
                    "generators": [
                        {"clusters": {"selector": {"matchLabels": {"fleet": "spoke"}}}},
                        {"list": {"elements": elements}},
                    ]
                }
            }
        ]
        if widget_also_on is not None:
            selector = {"matchLabels": widget_also_on}
            also = [{"clusters": {"selector": selector}}, {"list": {"elements": elements[:1]}}]
            generators.append({"matrix": {"generators": also}})
        (self.appsets / "addons-demo.yaml").write_text(yaml.safe_dump(appset(sources, generators)))

    def addon(self, name, files):
        where = self.root / "addons" / "demo" / name
        where.mkdir(parents=True, exist_ok=True)
        for fname, text in files.items():
            (where / fname).write_text(text)

    def run_gate(self, *argv):
        out = io.StringIO()
        with (
            mock.patch.object(gate.sys, "argv", ["render-addons.py", *argv]),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(out),
        ):
            try:
                rc = gate.main()
            except SystemExit as exc:
                rc = exc.code
        return rc, out.getvalue()

    def test_a_catalog_rendering_one_owner_per_object_passes(self):
        rc, out = self.run_gate()
        self.assertEqual(rc, 0, out)
        for line in (
            "  ok    widget@1.0.0 (development)",
            "  ok    widget@1.0.0 (production)",
            "  ok    gadget@2.0.0 (development)",
            "  ok    gadget@2.0.0 (staging)",
            "  ok    gadget@2.0.0 (hub)",
            "Rendered 5 addon×env combinations, 0 failed.",
            "Rendered 3 cluster-scoped object(s), 1 of them CustomResourceDefinitions; "
            "0 with more than one owning Application.",
        ):
            self.assertIn(line, out)
        self.assertNotIn(
            "widget@1.0.0 (staging)", out, "an environment with no values was rendered"
        )

    def test_a_unit_whose_generators_select_apart_cannot_run(self):
        """Every unit still renders; only ownership, which reads placement, stops."""
        self.write_appset(gadget_path="addons/demo/gadget", widget_also_on={"fleet": "hub"})
        rc, out = self.run_gate()
        self.assertEqual(rc, gate.gatelib.CANNOT_RUN, out)
        self.assertIn("Rendered 5 addon×env combinations, 0 failed.", out)
        self.assertIn(
            "Cannot run: addons-demo.yaml addons/demo/widget is deployed through generators "
            "that select different clusters (fleet=spoke | fleet=hub)",
            out,
        )

    def test_an_object_two_applications_install_fails_naming_both(self):
        self.addon("gadget", {"values.yaml": "clusterRole: widget\n"})
        rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn(
            "ClusterRole/widget is installed by 2 Applications: addons-demo.yaml addons/demo/gadget, "
            "addons-demo.yaml addons/demo/widget",
            out,
        )

    def test_a_chart_that_does_not_render_fails_each_environment(self):
        self.widgets.charts[("widget", "1.0.0")] = fake.chart_archive(
            "widget", "1.0.0", {"addon.yaml": "{{ .Values.missing.key }}\n"}
        )
        rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn("  FAIL  widget@1.0.0 (development)", out)
        self.assertIn("  FAIL  widget@1.0.0 (production)", out)
        self.assertIn("  ok    gadget@2.0.0 (hub)", out)
        self.assertIn("Rendered 5 addon×env combinations, 2 failed.", out)

    def test_an_element_pointing_at_no_directory_fails(self):
        self.write_appset(gadget_path="addons/demo/gizmo")
        rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn("path 'addons/demo/gizmo' does not exist", out)

    def test_a_run_under_the_floor_cannot_run(self):
        with mock.patch.object(gate, "MIN_COMBINATIONS", 6):
            rc, out = self.run_gate()
        self.assertEqual(rc, gate.gatelib.CANNOT_RUN, out)
        self.assertIn("rendered 5 combination(s), under the floor of 6", out)

    def test_a_skip_whose_chart_an_anonymous_client_can_fetch_is_stale(self):
        with (
            mock.patch.dict(gate.SKIP_CHARTS, {"gadget": "needs a registry login"}),
            mock.patch.object(gate, "MIN_COMBINATIONS", 2),
        ):
            rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn("  skip  gadget@2.0.0 — needs a registry login", out)
        self.assertIn("These skips claim a chart cannot be fetched, but it can:", out)
        self.assertIn("declared: needs a registry login", out)

    def test_a_directory_owner_that_reads_another_source_fails(self):
        owner = gate.DIRECTORY_OWNERS[0]
        path = self.appsets / owner.appset
        doc = yaml.safe_load(path.read_text())
        doc["spec"]["template"]["spec"]["source"]["path"] = "elsewhere"
        path.write_text(yaml.safe_dump(doc))
        rc, out = self.run_gate()
        self.assertEqual(rc, 1, out)
        self.assertIn("A directory-source ownership record no longer describes its source:", out)
        self.assertIn(f"{owner.appset}: ownership recorded for {owner.source}", out)

    def test_a_repository_that_stays_down_cannot_run(self):
        self.widgets.answer = lambda req: fake.http_error(req.full_url, 503)
        rc, out = self.run_gate()
        self.assertEqual(rc, gate.gatelib.CANNOT_RUN, out)
        self.assertIn(f"Cannot run: widget 1.0.0 from {self.WIDGETS} could not be read", out)

    def test_list_prints_every_unit_and_fetches_nothing(self):
        rc, out = self.run_gate("--list")
        self.assertEqual(rc, 0, out)
        self.assertIn("addons/demo/widget", out)
        self.assertIn("addons/demo/gadget", out)
        self.assertEqual(self.hosts.urls, [])

    def test_fetch_keeps_every_pinned_archive_and_renders_nothing(self):
        rc, out = self.run_gate("--fetch")
        self.assertEqual(rc, 0, out)
        for source, chart, version in (
            (self.WIDGETS, "widget", "1.0.0"),
            (f"oci://{self.GADGETS[0]}/charts/gadget", "gadget", "2.0.0"),
        ):
            archive = gate.registry.archive_path(source, chart, version, self.cache)
            self.assertTrue(archive.is_file(), f"{chart} {version} was not kept")
        self.assertNotIn("  ok    ", out)


if __name__ == "__main__":
    unittest.main()
