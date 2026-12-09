"""Unit tests for the secret-store reference gate.

The defect is a name restated in eleven places with nothing holding them equal,
so the failure this gate can have is a corpus that quietly loses members: a
reference it does not read is a reference that cannot disagree with anything.
Half the consumers are Go-template chart source that does not parse as YAML,
which is exactly the half a gate written against `yaml.safe_load_all` drops
while reporting a clean run over the rest.

So these concentrate on which references are FOUND, and on the two verdicts
whose absence is silent in a cluster: an ExternalSecret naming a store that is
not there, and a kustomize patch target that stops matching.
"""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import re
import tempfile
import unittest

import yaml
from gateloader import load

gate = load("check-secret-store-refs")

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


def refusing(key, value):
    """A condition admitting every namespace that does not carry `key: value`."""
    return {
        "namespaceSelector": {
            "matchExpressions": [{"key": key, "operator": "NotIn", "values": [value]}]
        }
    }


# The pair the shipped store carries: a namespace lacking either tenant label.
NOT_A_TENANT = [
    refusing("app.kubernetes.io/managed-by", "eks-agent-platform"),
    refusing("app.kubernetes.io/component", "tenant"),
]

# The labels the shipped tenant fence selects a tenant's namespace by.
TENANT = {
    "app.kubernetes.io/managed-by": "eks-agent-platform",
    "app.kubernetes.io/component": "tenant",
}


def store(
    name="aws-secrets-manager",
    api="external-secrets.io/v1",
    kind="ClusterSecretStore",
    conditions=NOT_A_TENANT,
):
    spec: dict = {"provider": {"aws": {"service": "SecretsManager", "region": "us-west-2"}}}
    if conditions is not None:
        spec["conditions"] = conditions
    return {"apiVersion": api, "kind": kind, "metadata": {"name": name}, "spec": spec}


def external_secret(name, store_name="aws-secrets-manager", api="external-secrets.io/v1"):
    return {
        "apiVersion": api,
        "kind": "ExternalSecret",
        "metadata": {"name": name},
        "spec": {
            "secretStoreRef": {"name": store_name, "kind": "ClusterSecretStore"},
            "target": {"name": name},
        },
    }


def appset(
    name,
    target_name="aws-secrets-manager",
    target_kind="ClusterSecretStore",
    patch="- op: replace\n  path: /spec/x\n  value: y",
):
    return {
        "apiVersion": "argoproj.io/v1alpha1",
        "kind": "ApplicationSet",
        "metadata": {"name": name},
        "spec": {
            "template": {
                "spec": {
                    "source": {
                        "path": "p",
                        "kustomize": {
                            "patches": [
                                {
                                    "target": {"kind": target_kind, "name": target_name},
                                    "patch": patch,
                                }
                            ]
                        },
                    }
                }
            }
        },
    }


CHART_TEMPLATE = """apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: {{ include "x.name" . }}-creds
  labels:
    {{- include "common.labels" . | indent 4 }}
spec:
  refreshInterval: 1h
  secretStoreRef:
    name: %s
    kind: ClusterSecretStore
  target:
    name: {{ include "x.name" . }}-creds
"""


class ReadingChartSource(unittest.TestCase):
    """The half of the corpus that does not parse as YAML."""

    def chart(self, store_name="aws-secrets-manager"):
        d = pathlib.Path(tempfile.mkdtemp())
        (d / "Chart.yaml").write_text("apiVersion: v2\nname: x\nversion: 0.1.0\n")
        (d / "templates").mkdir()
        p = d / "templates" / "externalsecret.yaml"
        p.write_text(CHART_TEMPLATE % store_name)
        return p

    def test_the_reference_is_read_out_of_go_template_text(self):
        """`yaml.safe_load_all` raises on this file. A gate that caught the
        parse error and continued would report a clean run over the consumers
        that happen to be plain manifests."""
        p = self.chart()
        with self.assertRaises(yaml.YAMLError):
            list(yaml.safe_load_all(p.read_text()))
        self.assertEqual(
            gate.helm_store_refs(p), [(p, "ClusterSecretStore", "aws-secrets-manager")]
        )

    def test_a_typo_in_chart_source_is_read_as_written(self):
        p = self.chart("aws-secretsmanager")
        self.assertEqual(gate.helm_store_refs(p)[0][2], "aws-secretsmanager")

    def test_a_name_outside_the_block_is_not_taken_for_the_store(self):
        """The block is located by its key and the fields read from inside it.
        A bare grep for `name:` would take the target's, or the metadata's."""
        p = self.chart()
        p.write_text(
            p.read_text().replace(
                "  refreshInterval: 1h\n",
                "  refreshInterval: 1h\n  decoy:\n    name: not-a-store\n",
            )
        )
        self.assertEqual([r[2] for r in gate.helm_store_refs(p)], ["aws-secrets-manager"])


class TheVerdict(unittest.TestCase):
    """main() over a planted tree."""

    def verdict(self, docs, appsets=(), contract=None, write=False, fixtures=()):
        root = pathlib.Path(tempfile.mkdtemp())
        (root / "addons").mkdir(parents=True)
        (root / "applicationsets").mkdir(parents=True)
        for i, doc in enumerate(docs):
            (root / "addons" / f"{i:02d}.yaml").write_text(yaml.safe_dump(doc))
        if fixtures:
            suite = root / "policies" / "kyverno" / "tests" / "suite"
            suite.mkdir(parents=True)
            (suite / "resources.yaml").write_text(yaml.safe_dump_all(fixtures))
        for i, doc in enumerate(appsets):
            (root / "applicationsets" / f"{i:02d}.yaml").write_text(yaml.safe_dump(doc))
        path = root / "contracts" / "secret-store.json"
        if contract is not None:
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(contract, indent=2) + "\n")
        saved = (gate.ROOT, gate.APPSET_DIR, gate.CONTRACT)
        gate.ROOT, gate.APPSET_DIR, gate.CONTRACT = (root, root / "applicationsets", path)
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = gate.main(["--write"] if write else [])
        finally:
            gate.ROOT, gate.APPSET_DIR, gate.CONTRACT = saved
        return rc, out.getvalue(), path

    def healthy(self):
        return [store(), external_secret("a"), external_secret("b")]

    def contract_for(self, name="aws-secrets-manager", api="external-secrets.io/v1"):
        return {
            "_generated": "scripts/check-secret-store-refs.py --write; the source "
            "of truth is the manifest under "
            "addons/bootstrap/secret-stores/. Edit that, then "
            "regenerate.",
            "_purpose": "Consumers outside this repository assert their chart "
            "defaults against these values instead of restating them.",
            "clusterSecretStore": {"apiVersion": api, "kind": "ClusterSecretStore", "name": name},
            "externalSecret": {"apiVersion": api},
        }

    def test_a_consistent_catalog_passes(self):
        """The control. Without it every case below could be failing for a
        reason the case did not plant."""
        rc, out, _ = self.verdict(self.healthy(), contract=self.contract_for())
        self.assertEqual(rc, 0, out)

    def test_the_kyverno_suites_fixtures_are_not_consumers(self):
        """What a tenant might write is not a reference the catalog ships."""
        fixture = external_secret("tenant", store_name="a-tenants-own-store")
        rc, out, _ = self.verdict(self.healthy(), contract=self.contract_for(), fixtures=[fixture])
        self.assertEqual(rc, 0, out)
        self.assertIn("named by 2 secretStoreRef(s)", out)

    def test_an_external_secret_naming_an_undeclared_store_is_reported(self):
        docs = self.healthy()
        docs[1]["spec"]["secretStoreRef"]["name"] = "aws-secretsmanager"
        rc, out, _ = self.verdict(docs, contract=self.contract_for())
        self.assertEqual(rc, 1, out)
        self.assertIn("SecretSyncedError", out)

    def test_a_patch_target_that_stops_matching_is_reported(self):
        """kustomize exits 0 on an unmatched target and emits the unpatched
        base, so nothing downstream can fail on this."""
        rc, out, _ = self.verdict(
            self.healthy(),
            appsets=[appset("s", "aws-secretsmanager")],
            contract=self.contract_for(),
        )
        self.assertEqual(rc, 1, out)
        self.assertIn("does not treat an unmatched target as an error", out)

    def test_a_patch_target_that_matches_is_not_reported(self):
        rc, out, _ = self.verdict(
            self.healthy(), appsets=[appset("s")], contract=self.contract_for()
        )
        self.assertEqual(rc, 0, out)

    def test_a_reference_naming_no_store_at_all_is_reported(self):
        docs = self.healthy()
        docs[1]["spec"]["secretStoreRef"]["name"] = ""
        rc, out, _ = self.verdict(docs, contract=self.contract_for())
        self.assertEqual(rc, 1, out)
        self.assertIn("names no store at all", out)

    def test_two_external_secret_versions_leave_nothing_to_publish(self):
        docs = self.healthy()
        docs[2]["apiVersion"] = "external-secrets.io/v1beta1"
        rc, out, _ = self.verdict(docs, contract=self.contract_for())
        self.assertEqual(rc, 1, out)
        self.assertIn("pinning to a coin flip", out)

    def test_two_cluster_stores_leave_the_contract_undecided(self):
        docs = self.healthy() + [store(name="aws-secrets-manager-2")]
        rc, out, _ = self.verdict(docs, contract=self.contract_for())
        self.assertEqual(rc, 1, out)
        self.assertIn("has not decided", out)

    def test_a_contract_that_drifted_from_the_manifest_is_reported(self):
        """The failure mode of publishing: consumers assert against it and
        pass, which is worse than having nothing to assert against."""
        rc, out, _ = self.verdict(self.healthy(), contract=self.contract_for("aws-secretsmanager"))
        self.assertEqual(rc, 1, out)
        self.assertIn("is not what this tree declares", out)

    def test_a_contract_differing_only_in_shape_is_reported(self):
        """Compared as bytes. A file carrying an extra key, or the same four
        fields reordered, is not what the generator produces — and a consumer
        reads the file, not the four fields this gate happens to look at."""
        contract = self.contract_for()
        contract["clusterSecretStore"]["extra"] = "surplus"
        rc, out, _ = self.verdict(self.healthy(), contract=contract)
        self.assertEqual(rc, 1, out)
        self.assertIn("is not what this tree declares", out)

    def test_the_written_contract_is_what_the_check_compares_against(self):
        """`--write` then check must pass, or the generator and the comparison
        have come apart and every run is red with no way to fix it."""
        rc, out, path = self.verdict(self.healthy(), write=True)
        self.assertEqual(rc, 0, out)
        root = path.parent.parent
        saved = (gate.ROOT, gate.APPSET_DIR, gate.CONTRACT)
        gate.ROOT, gate.APPSET_DIR, gate.CONTRACT = (root, root / "applicationsets", path)
        try:
            with contextlib.redirect_stdout(io.StringIO()) as second:
                rc = gate.main([])
        finally:
            gate.ROOT, gate.APPSET_DIR, gate.CONTRACT = saved
        self.assertEqual(rc, 0, second.getvalue())

    def test_a_missing_contract_is_reported(self):
        rc, out, _ = self.verdict(self.healthy())
        self.assertEqual(rc, 1, out)
        self.assertIn("does not exist", out)

    def test_a_contract_that_does_not_parse_is_reported(self):
        """A contract a consumer cannot parse is one it skips, which lands it
        back where it started: restating the name and hoping. It is caught by
        the same byte comparison as every other difference — unparseable is not
        a separate case once the file has to be exactly what the generator
        emits."""
        _rc, _out, path = self.verdict(self.healthy(), contract=self.contract_for())
        path.write_text("{not json")
        root = path.parent.parent
        saved = (gate.ROOT, gate.APPSET_DIR, gate.CONTRACT)
        gate.ROOT, gate.APPSET_DIR, gate.CONTRACT = (root, root / "applicationsets", path)
        try:
            with contextlib.redirect_stdout(io.StringIO()) as out:
                rc = gate.main([])
        finally:
            gate.ROOT, gate.APPSET_DIR, gate.CONTRACT = saved
        self.assertEqual(rc, 1)
        self.assertIn("is not what this tree declares", out.getvalue())

    def test_write_regenerates_the_contract_from_the_tree(self):
        rc, out, path = self.verdict(self.healthy(), write=True)
        self.assertEqual(rc, 0, out)
        written = json.loads(path.read_text())
        self.assertEqual(written["clusterSecretStore"]["name"], "aws-secrets-manager")
        self.assertEqual(written["externalSecret"]["apiVersion"], "external-secrets.io/v1")

    def test_no_store_declared_cannot_run(self):
        """Exit 2. A tree with no store is a gate with nothing to compare
        against, which reports the same as a tree whose references all resolve."""
        rc, out, _ = self.verdict([external_secret("a")], contract=self.contract_for())
        self.assertEqual(rc, gate.gatelib.CANNOT_RUN, out)
        self.assertIn("examined nothing", out)

    def test_no_consumer_at_all_cannot_run(self):
        rc, out, _ = self.verdict([store()], contract=self.contract_for())
        self.assertEqual(rc, gate.gatelib.CANNOT_RUN, out)
        self.assertIn("read no consumer", out)


def rule(groups=("*",), resources=("*",), operations=("CREATE", "UPDATE"), scope="Namespaced"):
    found = {
        "apiGroups": list(groups),
        "resources": list(resources),
        "operations": list(operations),
    }
    if scope is not None:
        found["scope"] = scope
    return found


def refusal(rules=None, actions=("Deny",), labels=None):
    """A ValidatingPolicy refusing a tenant every External Secrets kind."""
    return {
        "apiVersion": "policies.kyverno.io/v1",
        "kind": "ValidatingPolicy",
        "metadata": {"name": "refusal"},
        "spec": {
            "validationActions": list(actions),
            "matchConstraints": {
                "namespaceSelector": {"matchLabels": labels or dict(TENANT)},
                "resourceRules": [rule()] if rules is None else rules,
            },
        },
    }


class TheStoreRefusesATenant(TheVerdict):
    """A tenant naming the cluster store reads whatever its controller can.

    External Secrets admits a namespace that any one condition matches, so each
    condition is held to the tenant fence's selector on its own, and the store
    must still admit the namespaces this catalog's own consumers run in.
    """

    def judge(self, conditions, appsets=()):
        docs = [store(conditions=conditions), external_secret("a")]
        return self.verdict(docs, appsets=appsets, contract=self.contract_for())[:2]

    def test_the_shipped_fence_names_the_tenant_labels(self):
        self.assertEqual(gate.tenant_labels(gate.TENANT_FENCE), TENANT)

    def test_a_store_without_conditions_admits_every_namespace(self):
        absent: list[list[dict] | None] = [None, []]
        for conditions in absent:
            with self.subTest(conditions=conditions):
                rc, out = self.judge(conditions)
                self.assertEqual(rc, 1, out)
                self.assertIn("declares no conditions", out)

    def test_one_condition_the_tenant_labels_pass_is_reported(self):
        """Either condition alone would admit a tenant's namespace."""
        weakened: list[dict] = [
            refusing("app.kubernetes.io/managed-by", "helm"),
            refusing("app.kubernetes.io/team", "tenant"),
            {"namespaceSelector": {}},
        ]
        for weak in weakened:
            with self.subTest(condition=weak):
                rc, out = self.judge([NOT_A_TENANT[0], weak])
                self.assertEqual(rc, 1, out)
                self.assertIn("condition 1 admits a namespace carrying the labels", out)
                self.assertNotIn("condition 0", out)

    def test_a_condition_naming_namespaces_is_reported(self):
        for named in ({"namespaces": ["monitoring"]}, {"namespaceRegexes": ["^monitoring$"]}):
            with self.subTest(condition=named):
                rc, out = self.judge([*NOT_A_TENANT, named])
                self.assertEqual(rc, 1, out)
                self.assertIn("condition 2 admits namespaces by name", out)

    def test_an_operator_no_selector_has_is_reported(self):
        typo = {
            "namespaceSelector": {
                "matchExpressions": [
                    {
                        "key": "app.kubernetes.io/component",
                        "operator": "Notin",
                        "values": ["tenant"],
                    }
                ]
            }
        }
        rc, out = self.judge([NOT_A_TENANT[0], typo])
        self.assertEqual(rc, 1, out)
        self.assertIn("condition 1 has a requirement whose operator", out)

    def test_conditions_admitting_no_unlabelled_namespace_are_reported(self):
        """Refusing every tenant by admitting only a label nothing carries."""
        only = {"namespaceSelector": {"matchLabels": {"app.kubernetes.io/component": "platform"}}}
        rc, out = self.judge([only])
        self.assertEqual(rc, 1, out)
        self.assertIn("admit no namespace that carries no label", out)
        self.assertNotIn("admits a namespace carrying the labels", out)

    def test_a_condition_selecting_nothing_admits_nothing(self):
        rc, out = self.judge([*NOT_A_TENANT, {}, "not a condition"])
        self.assertEqual(rc, 0, out)

    def test_a_requirement_rules_a_tenant_out_only_on_the_tenants_own_labels(self):
        rules_out = [
            {"matchLabels": {"app.kubernetes.io/component": "platform"}},
            {
                "matchExpressions": [
                    {"key": "app.kubernetes.io/component", "operator": "In", "values": ["x"]}
                ]
            },
            {
                "matchExpressions": [
                    {
                        "key": "app.kubernetes.io/component",
                        "operator": "NotIn",
                        "values": ["tenant"],
                    }
                ]
            },
            {
                "matchExpressions": [
                    {"key": "app.kubernetes.io/component", "operator": "DoesNotExist"}
                ]
            },
            {
                "matchExpressions": [
                    {"key": "app.kubernetes.io/team", "operator": "Exists"},
                    {
                        "key": "app.kubernetes.io/managed-by",
                        "operator": "NotIn",
                        "values": ["eks-agent-platform"],
                    },
                ]
            },
        ]
        lets_in = [
            {},
            {"matchLabels": {"app.kubernetes.io/component": "tenant"}},
            {"matchLabels": {"app.kubernetes.io/team": "platform"}},
            {
                "matchExpressions": [
                    {"key": "app.kubernetes.io/component", "operator": "In", "values": ["tenant"]}
                ]
            },
            {
                "matchExpressions": [
                    {"key": "app.kubernetes.io/component", "operator": "NotIn", "values": ["x"]}
                ]
            },
            {"matchExpressions": [{"key": "app.kubernetes.io/component", "operator": "Exists"}]},
            {"matchExpressions": [{"key": "app.kubernetes.io/team", "operator": "DoesNotExist"}]},
        ]
        for selector in rules_out:
            with self.subTest(rules_out=selector):
                self.assertTrue(gate.rules_out(selector, TENANT))
        for selector in lets_in:
            with self.subTest(lets_in=selector):
                self.assertFalse(gate.rules_out(selector, TENANT))

    def test_one_condition_refusing_the_pair_passes(self):
        """Stricter than the shipped pair: it refuses the operator's own
        namespace too, which nothing here holds against it."""
        both = {
            "namespaceSelector": {
                "matchExpressions": [
                    *NOT_A_TENANT[0]["namespaceSelector"]["matchExpressions"],
                    *NOT_A_TENANT[1]["namespaceSelector"]["matchExpressions"],
                ]
            }
        }
        rc, out = self.judge([both])
        self.assertEqual(rc, 0, out)

    def test_a_patch_reaching_the_conditions_is_reported(self):
        for patch in (
            "- op: remove\n  path: /spec/conditions",
            "- op: replace\n  path: /spec/conditions/0/namespaceSelector\n  value: {}",
            "- op: add\n  path: /spec/conditions/-\n  value: {namespaces: [tenants-a]}",
            "- op: replace\n  path: /spec\n  value: {}",
            "- op: move\n  from: /spec/conditions/1\n  path: /metadata/annotations/x",
            "spec:\n  conditions: []",
            "spec:\n  $patch: replace",
            "spec: none",
            "- op: [",
            "- not an op",
            "a scalar",
            None,
        ):
            with self.subTest(patch=patch):
                rc, out = self.judge(NOT_A_TENANT, appsets=[appset("s", patch=patch)])
                self.assertEqual(rc, 1, out)
                self.assertIn("a kustomize patch on the ClusterSecretStore can change", out)

    def test_a_patch_elsewhere_on_the_store_is_not_reported(self):
        for patch in (
            "- op: replace\n  path: /spec/provider/aws/region\n  value: eu-west-1",
            "- op: replace\n  path: /spec/conditionsAside\n  value: x\n- {}",
            "spec:\n  provider: {aws: {region: eu-west-1}}",
        ):
            with self.subTest(patch=patch):
                rc, out = self.judge(NOT_A_TENANT, appsets=[appset("s", patch=patch)])
                self.assertEqual(rc, 0, out)

    def test_a_namespaced_stores_patch_is_not_the_cluster_stores(self):
        docs = [store(), store(kind="SecretStore"), external_secret("a")]
        rc, out, _ = self.verdict(
            docs,
            appsets=[appset("s", target_kind="SecretStore", patch="- op: remove\n  path: /spec")],
            contract=self.contract_for(),
        )
        self.assertEqual(rc, 0, out)

    def test_the_store_is_read_out_of_the_document_declaring_it(self):
        """Its file can hold other documents, and a store read as nothing is
        one with no conditions, which is refused."""
        path = pathlib.Path(tempfile.mkdtemp()) / "stores.yaml"
        path.write_text(
            yaml.safe_dump_all([{"kind": "ConfigMap", "metadata": {"name": "x"}}, store()])
        )
        self.assertEqual(gate.declared_store(path, "aws-secrets-manager"), store())
        self.assertEqual(gate.declared_store(path, "another"), {})
        self.assertIn("declares no conditions", gate.condition_problems({}, path, TENANT)[0])

    def external_secrets(self, *docs):
        """main() over the healthy tree, with POLICY_DIR holding `docs` alone."""
        root = pathlib.Path(tempfile.mkdtemp())
        base = root / "group" / "base"
        base.mkdir(parents=True)
        for i, doc in enumerate(docs):
            (base / f"{i:02d}.yaml").write_text(yaml.safe_dump(doc))
        saved = gate.POLICY_DIR
        gate.POLICY_DIR = root
        try:
            return self.judge(NOT_A_TENANT)
        finally:
            gate.POLICY_DIR = saved

    def test_a_tenant_left_an_external_secrets_kind_is_reported(self):
        """The conditions mean nothing while a tenant can write any External Secrets kind."""
        both = ["external-secrets.io", "generators.external-secrets.io"]
        cases = {
            "no policy": [],
            "auditing": [refusal(actions=["Audit"])],
            "another selector": [refusal(labels={"app.kubernetes.io/component": "tenant"})],
            "not a ValidatingPolicy": [{**refusal(), "kind": "MutatingPolicy"}],
            "creates alone": [refusal(rules=[rule(operations=["CREATE"])])],
            "one group by name": [refusal(rules=[rule(groups=["external-secrets.io"])])],
            "today's groups by name": [refusal(rules=[rule(groups=both)])],
            "some kinds": [refusal(rules=[rule(resources=["externalsecrets", "secretstores"])])],
            "every scope": [refusal(rules=[rule(scope=None)])],
        }
        for name, docs in cases.items():
            with self.subTest(case=name):
                rc, out = self.external_secrets(*docs)
                self.assertEqual(rc, 1, out)
                self.assertIn("a create or an update of every", out)

    def test_a_refusal_matching_a_delete_is_reported(self):
        """The namespace controller deletes each kind as it empties a tenant's namespace."""
        cases = {
            "deletes too": [refusal(rules=[rule(operations=["CREATE", "UPDATE", "DELETE"])])],
            "every operation": [refusal(rules=[rule(operations=["*"])])],
            "a delete in another rule": [refusal(rules=[rule(), rule(operations=["DELETE"])])],
        }
        for name, docs in cases.items():
            with self.subTest(case=name):
                rc, out = self.external_secrets(*docs)
                self.assertEqual(rc, 1, out)
                self.assertIn("matching no delete", out)

    def test_a_policy_refusing_every_kind_and_no_delete_passes(self):
        rc, out = self.external_secrets({"kind": "ConfigMap"}, refusal())
        self.assertEqual(rc, 0, out)
        self.assertIn("refuses such a namespace every External Secrets kind", out)

    def test_the_shipped_refusal_is_found(self):
        self.assertIsNotNone(gate.external_secrets_refusal(TENANT))

    def test_a_fence_selecting_no_namespace_by_label_cannot_run(self):
        """Without the fence's labels there is no tenant to hold the store to."""
        root = pathlib.Path(tempfile.mkdtemp())
        unselecting = root / "fence.yaml"
        unselecting.write_text(
            yaml.safe_dump({"kind": "ValidatingPolicy", "spec": {"matchConstraints": {}}})
        )
        for fence in (unselecting, root / "absent.yaml"):
            with self.subTest(fence=fence.name):
                saved = gate.TENANT_FENCE
                gate.TENANT_FENCE = fence
                try:
                    rc, out = self.judge(NOT_A_TENANT)
                finally:
                    gate.TENANT_FENCE = saved
                self.assertEqual(rc, gate.gatelib.CANNOT_RUN, out)
                self.assertIn("selects no namespace by label", out)


HOSTILE = "AKIAIOSFODNN7EXAMPLE/wJalrXUtnFEMI+K7MDENG+bPxRfiCY"


class NothingUnverifiedIsEchoed(unittest.TestCase):
    """A value this gate did not verify is a name never reaches the output.

    Every value here arrives from disk, and one of those files is named for
    secrets: `contracts/secret-store.json` is parsed as arbitrary JSON, so
    whatever somebody puts in it is what a message would repeat. "It only ever
    holds a store name" is the assumption that fails, and it fails into a log
    that CI keeps.
    """

    def test_a_real_name_is_printed_as_written(self):
        self.assertEqual(gate.printable("aws-secrets-manager"), "aws-secrets-manager")
        self.assertEqual(gate.printable("ClusterSecretStore", gate.KIND), "ClusterSecretStore")
        self.assertEqual(
            gate.printable("external-secrets.io/v1beta1", gate.GROUP_VERSION),
            "external-secrets.io/v1beta1",
        )

    def test_a_credential_shaped_value_is_withheld(self):
        self.assertEqual(gate.printable(HOSTILE), gate.UNPRINTABLE)

    def test_a_value_carrying_a_separator_a_name_cannot_have_is_withheld(self):
        for value in (
            HOSTILE,
            "a b",
            "a\nb",
            "a/b",
            "a=b",
            "A",
            "-a",
            "a-",
            "a" * 254,
            "",
            "eyJhbGciOiJIUzI1NiJ9.e30.x",
        ):
            with self.subTest(value=value[:20]):
                self.assertEqual(gate.printable(value), gate.UNPRINTABLE)

    def test_a_non_string_is_withheld(self):
        for value in (None, 3, ["aws-secrets-manager"], {"a": 1}):
            with self.subTest(value=value):
                self.assertEqual(gate.printable(value), gate.UNPRINTABLE)

    def test_the_stand_in_is_a_constant_rather_than_a_truncation(self):
        """A prefix of a value that is not a name is still whatever that value
        was, which is the whole objection."""
        self.assertNotIn(HOSTILE[:8], gate.printable(HOSTILE))


class TheOutputCarriesNothingItDidNotVerify(TheVerdict):
    """End to end, through both paths that echo a value read off disk."""

    def test_a_hostile_value_in_the_contract_is_not_repeated(self):
        contract = self.contract_for()
        contract["clusterSecretStore"]["name"] = HOSTILE
        rc, out, _ = self.verdict(self.healthy(), contract=contract)
        self.assertEqual(rc, 1, out)
        self.assertNotIn(HOSTILE, out)
        self.assertNotIn("AKIA", out)
        self.assertIn(
            "Regenerate",
            out,
            "the remedy is the same whatever the difference is, and it is what the reader needs",
        )

    def test_a_hostile_value_in_a_consumer_is_not_repeated(self):
        docs = self.healthy()
        docs[1]["spec"]["secretStoreRef"]["name"] = HOSTILE
        rc, out, _ = self.verdict(docs, contract=self.contract_for())
        self.assertEqual(rc, 1, out)
        self.assertNotIn(HOSTILE, out)
        self.assertIn(gate.UNPRINTABLE, out)

    def test_a_hostile_value_in_a_patch_target_is_not_repeated(self):
        rc, out, _ = self.verdict(
            self.healthy(), appsets=[appset("s", HOSTILE)], contract=self.contract_for()
        )
        self.assertEqual(rc, 1, out)
        self.assertNotIn(HOSTILE, out)

    def test_a_hostile_apiversion_is_not_repeated(self):
        docs = self.healthy()
        docs[2]["apiVersion"] = HOSTILE
        rc, out, _ = self.verdict(docs, contract=self.contract_for())
        self.assertEqual(rc, 1, out)
        self.assertNotIn(HOSTILE, out)

    def test_every_marker_has_its_reason_above_it(self):
        """A bare `# codeql[...]` is the thing that rots.

        The marker does not suppress — code scanning runs here as default setup
        and reads no suppression comment for this query — so it is a comment
        addressed to a person, and a comment addressed to a person that says
        only a rule id says nothing. Stripped to the marker it is
        indistinguishable from somebody silencing a finding they did not read,
        and there is no way to tell which it was six months later.

        Ordering rather than a window: the reason has to come BEFORE the marker,
        because a reader meets them in that order. How many lines separate them
        is not a property worth pinning.
        """
        source = (ROOT / "scripts" / "check-secret-store-refs.py").read_text()
        lines = source.splitlines()
        marked = [i for i, line in enumerate(lines) if "codeql[" in line]
        self.assertTrue(
            marked,
            "the markers are gone; if the query stopped matching, delete this test with them",
        )
        REASON = "secret store is the thing that holds secrets"
        self.assertIn(
            REASON,
            source,
            "no marker in this file says what the scanner matched or why the match is wrong",
        )
        for i in marked:
            with self.subTest(line=i + 1):
                above = "\n".join(lines[:i])
                self.assertTrue(
                    REASON in above or "same reason as" in above,
                    "this marker neither carries the reason nor points at it — "
                    "on its own it is indistinguishable from somebody silencing "
                    "a finding they did not read",
                )

    def test_the_marker_does_not_claim_to_suppress(self):
        """It did not. The alerts stayed open with it in place and were closed
        in the scanner's own database, which is not in this tree — so prose
        here saying the finding is suppressed at the site would be the same
        class of defect this gate exists to catch, one level up."""
        source = (ROOT / "scripts" / "check-secret-store-refs.py").read_text()
        self.assertIn("does NOT suppress anything", source)
        self.assertNotIn("Suppressed at the site", source)

    def test_no_value_is_rebuilt_to_defeat_the_dataflow(self):
        """The alternative to a suppression is contorting the code until the
        analyser loses the trail — rebuilding a verified string character by
        character out of a literal alphabet. A reader can disagree with a
        suppression; they cannot see a defeated dataflow at all."""
        source = (ROOT / "scripts" / "check-secret-store-refs.py").read_text()
        self.assertNotIn("ALPHABET", source)
        self.assertIn("return text if grammar.fullmatch(text) else UNPRINTABLE", source)

    def test_the_contract_is_never_parsed_for_a_message(self):
        """It was `json.dumps(have)`, which put arbitrary file content into the
        output. The file is compared as bytes now and no message reads from it:
        the reader has it open, and the fix is the same whatever differs."""
        source = (ROOT / "scripts" / "check-secret-store-refs.py").read_text()
        self.assertNotIn("json.dumps(have", source)
        self.assertNotIn("json.loads(CONTRACT", source)
        self.assertIn('CONTRACT.read_text(encoding="utf-8") != rendered(want)', source)


class TheShippedCatalog(unittest.TestCase):
    """Over the tree, so a reference added later is checked here."""

    declared: dict[tuple[str, str], tuple[pathlib.Path, str]]
    consumers: list[tuple[pathlib.Path, str, str]]
    versions: dict[str, list[pathlib.Path]]

    @classmethod
    def setUpClass(cls):
        cls.declared, cls.consumers, cls.versions = gate.survey()

    def test_the_catalog_passes(self):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(gate.main([]), 0, out.getvalue())

    def test_every_reference_the_tree_holds_is_in_the_corpus(self):
        """Derived per file rather than counted. A second, cruder reading finds
        the files; this asserts the gate's own two readers found the same ones,
        so a reader that stops matching fails here rather than shrinking the
        corpus quietly.

        The key, not the word: prose naming `secretStoreRef` is not a reference,
        and matching the bare substring picks up this repository's own CI
        comments about the gate.
        """
        key = re.compile(r"^\s*secretStoreRef:\s*$", re.M)
        grepped = {
            path for path in gate.tracked_yaml() if key.search(path.read_text(encoding="utf-8"))
        }
        self.assertEqual({p for p, _k, _n in self.consumers}, grepped)

    def test_the_corpus_spans_both_readers(self):
        """One of them is chart source. A catalog whose consumers were all plain
        manifests would pass a gate with no Go-template reader at all."""
        helm = [p for p, _k, _n in self.consumers if gate.gatelib.is_helm_template(p)]
        plain = [p for p, _k, _n in self.consumers if not gate.gatelib.is_helm_template(p)]
        self.assertTrue(
            helm, "no chart-source consumer — the text reader is exercised by nothing on this tree"
        )
        self.assertTrue(plain)

    def test_the_published_contract_is_the_declared_store(self):
        published = json.loads(gate.CONTRACT.read_text(encoding="utf-8"))
        (kind, name), (path, api) = next(
            iter({k: v for k, v in self.declared.items() if k[0] == gate.CLUSTER_STORE}.items())
        )
        self.assertEqual(
            published["clusterSecretStore"],
            {"apiVersion": api, "kind": kind, "name": name},
            f"{gate.rel(gate.CONTRACT)} and {gate.rel(path)} "
            f"disagree about the store this catalog owns",
        )

    def test_the_contract_is_not_ignored_by_git(self):
        """A published contract that git refuses to track is one no consumer can
        fetch. `.gitignore` carries `*secret*.json` under its secrets rules, and
        the file's own name matches it."""
        import subprocess

        proc = subprocess.run(
            [
                "git",
                "-C",
                str(ROOT),
                "ls-files",
                "--error-unmatch",
                str(gate.CONTRACT.relative_to(ROOT)),
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            proc.returncode, 0, f"{gate.rel(gate.CONTRACT)} is not tracked: {proc.stderr.strip()}"
        )


if __name__ == "__main__":
    unittest.main()
