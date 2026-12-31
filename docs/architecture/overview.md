# Architecture Overview

## GitOps Model

This repository implements the **App-of-Apps** pattern for ArgoCD. It is the EKS ArgoCD addon catalog. The OpenTofu/Terragrunt infrastructure ([landing-zone](https://github.com/nanohype/landing-zone)) deploys ArgoCD and creates a root Application that points to this repository's `applicationsets/` directory.

```mermaid
graph TD
    IaC[landing-zone OpenTofu] -->|deploys| ArgoCD
    IaC -->|creates| AppOfApps[App-of-Apps Application]
    AppOfApps -->|references| AppSets[ApplicationSets]
    AppSets -->|generates| BootApps[Bootstrap Apps]
    AppSets -->|generates| NetApps[Networking Apps]
    AppSets -->|generates| SecApps[Security Apps]
    AppSets -->|generates| ObsApps[Observability Apps]
    AppSets -->|generates| OpsApps[Operations Apps]
    AppSets -->|generates| PolApps[Policy Apps]
    AppSets -->|generates| ArgoApps[Argo Platform Apps]
    AppSets -->|generates| DruidApps[Druid Tenant Apps]
```

## ApplicationSet Pattern

Most ApplicationSets use the **matrix generator**. The other eleven each deploy one addon, such as `addons-karpenter`, `addons-loki` and `addons-otel-gateway`, and use a `clusters` generator alone. A matrix combines:

1. **Clusters generator** — selects clusters by label `argocd.argoproj.io/secret-type: cluster`
2. **List generator** — defines addons with name, namespace, path, and sync wave

There are two template styles depending on the addon type:

**Helm addons** use ArgoCD multi-source. The chart is fetched from the Helm repo, and values are resolved from this Git repository via a `$values` ref:
```yaml
sources:
  - repoURL: '{{ .chartRepo }}'
    chart: '{{ .chart }}'
    targetRevision: '{{ .chartVersion }}'
    helm:
      valueFiles:
        - $values/{{ .path }}/values.yaml
        - $values/{{ .path }}/values-{{ index .metadata.labels "environment" }}.yaml
  - repoURL: '{{ index .metadata.annotations "gitops/repo-url" }}'
    targetRevision: '{{ index .metadata.annotations "gitops/repo-branch" }}'
    ref: values
```

**Kustomize addons** use single-source with environment-specific overlay paths:
```yaml
source:
  repoURL: '{{ index .metadata.annotations "gitops/repo-url" }}'
  targetRevision: '{{ index .metadata.annotations "gitops/repo-branch" }}'
  path: '{{ .path }}/overlays/{{ index .metadata.labels "environment" }}'
```

The `repoURL` is never hardcoded. Every ApplicationSet reads it from the
`gitops/repo-url` annotation on the ArgoCD cluster Secret (published by
cluster-bootstrap), so a fork stays self-referential and the fork-safety gate
passes. Nor is the revision: `targetRevision` comes from the `gitops/repo-branch`
annotation on the same Secret, and `scripts/check-catalog-revision.py` refuses a
catalog source that pins one. This enables a single ApplicationSet definition to deploy across
development, staging, and production clusters.

## Sync Wave Ordering

Sync waves order when each category's Applications are created. The app-of-apps moves to
the next wave once the ApplicationSets in the current one have generated their
Applications, not once those have synced, so waves do not make one Application wait for
another's sync. An Application that renders a kind whose CRD another installs carries
`SkipDryRunOnMissingResource=true` instead, and retries without end, refreshing so that
each attempt syncs the newest revision; `scripts/check-sync-waves.py` records every such
consumer in `CRD_PRECEDENCE` and holds both. A pod that names a
PriorityClass the cluster does not have is refused outright, so the PriorityClasses are
created first, at -1, and the same script fails a class a rendered pod names unless the
API server or an ApplicationSet at a lower wave than the pod's own creates it.

```mermaid
graph LR
    A[Wave -1 to 2: Bootstrap] --> B[Wave 1: Networking]
    B --> C[Wave 5: Karpenter]
    C --> D[Wave 10-12: Security]
    D --> W[Wave 13: Argo Workflows CRDs]
    W --> E[Wave 20-23: Policies]
    E --> AI[Wave 21-44: AI Platform]
    AI --> F[Wave 29-34: Observability / 30: Gateway API CRDs]
    F --> G[Wave 40-44: Operations]
    G --> H[Wave 50-52: Argo Platform]
    H --> I[Wave 50-60: Apps]
    I --> J[Wave 100: Tenants]
```

| Wave | Category | Components |
|------|----------|------------|
| -1 | Bootstrap | `storage-classes`, `priority-classes`, `portal-reader` |
| 0 | Bootstrap | `cert-manager`, `external-secrets`, `prometheus-operator-crds` |
| 1 | Networking | `cilium`, `aws-load-balancer-controller`, `external-dns` |
| 1 | Bootstrap | The ClusterSecretStores: `secret-stores`, `secret-stores-managed` |
| 2 | Bootstrap | `metrics-server`, `reloader` |
| 5 | Karpenter | `karpenter` (nodes ready before workloads) |
| 10-12 | Security | `kyverno` (10), `trivy-operator` (11), `falco` (12), `falco-resources` (12) |
| 13 | CRDs | `argo-workflows-crds`, ahead of the operator chart that declares argoproj.io CRs |
| 20-23 | Policies | `kyverno-pss` (20), `kyverno-best-practices` (21), `kyverno-supply-chain` (22), `kyverno-networking` (23), `kyverno-identity` (23) |
| 21-44 | AI Platform | The agent operator `eks-agent-platform-operator` (21), `envoy-gateway-crds` (40), `envoy-ai-gateway-crds` (40), `envoy-gateway` (41), `envoy-ai-gateway` (42), its GatewayClass `gateway-classes` (42) and its seed ExternalSecrets `envoy-ai-gateway-seeds` (42), the agent platform's CRs `agent-platform` (44) |
| 29-34 | Observability | `kube-state-metrics` (29), `loki` (30), `tempo` (31), `otel-agent` (32), `otel-gateway` (32), `opencost` (33), `grafana-operator` (34) |
| 30 | CRDs | The Gateway API's: `gateway-api-crds` |
| 40-44 | Operations | `velero` (40), `vpa` (41), `goldilocks` (42), `goldilocks-resources` (42), `karpenter-resources` (42), `descheduler` (43), `keda` (44) |
| 50-52 | Argo Platform | `argo-rollouts` (50), `argo-events` (51), `argo-rollouts-resources` (51), `argo-workflows` (52), `argo-workflows-resources` (52) |
| 60 | Dashboards | `dashboards`: Grafana dashboards, alert rules and datasources, on full-tier clusters; `dashboards-hub`, `dashboards-agent-platform`, `dashboards-falco`, `dashboards-spokes`, `dashboards-velero` and `dashboards-opencost`: the boards and alert rules of the hub's systems, the agent platform, Falco, the other systems every spoke runs and the hub does not, Velero and OpenCost, only where those run |
| 100 | Tenants | `portal-tenants`, the tenant boundary manifests the portal commits |

Each Application is named as Argo CD names it; `scripts/check-sync-waves.py` holds this
table and the README's to the ApplicationSets, in both directions.

## Helm Values Pattern

The majority of addons use Helm charts managed via ArgoCD multi-source:

```
addons/<category>/<addon>/
  values.yaml              → complete base configuration (shared across all environments)
  values-development.yaml  → development-specific overrides ONLY (delta from base)
  values-staging.yaml      → staging-specific overrides ONLY
  values-production.yaml   → production-specific overrides ONLY
```

ArgoCD merges the environment-specific values on top of the base values. This eliminates duplication and makes environment differences explicit.

## Kustomize Addons

Some addons use pure Kustomize without Helm:

- **storage-classes** — EBS gp3 StorageClass and gp2 default removal
- **priority-classes** — PriorityClass resources for platform and tenant workload tiers
- **karpenter-resources** — EC2NodeClass and NodePool CRDs with environment-specific patches: the `default` class, and the `druid` class the catalog's Druid NodePools launch from. Both boot a pinned Bottlerocket release, production's in the base and development's and staging's in their overlays, and no environment's release is newer than the one before it in that order (`scripts/check-node-images.py`). The release must ship a variant for the cluster's Kubernetes minor, so an EKS minor upgrade moves the pins first (`docs/runbooks/troubleshooting.md`)
- **Kyverno policies** — CEL policy kinds (`policies.kyverno.io/v1`): ValidatingPolicies for best-practice and pod-security checks, a MutatingPolicy for adopt-mode load-balancer subnets, and the supply-chain ImageValidatingPolicy, with JSON patch overlays setting `validationActions` per environment. A ValidatingPolicy in the networking group keeps a tenant's egress the eks-agent-platform operator's to widen, refusing in a tenant namespace a NetworkPolicy that declares egress, any write or delete of a `cilium.io` object, and any change to or delete of a network object the operator labels as its own, from anyone but the operator, with Cilium's own writes skipped and Kubernetes' deletes with the namespace admitted, and denies on every environment. A second holds Envoy Gateway's proxy labels in a tenant namespace, on an object or in its pod template, to the chain that makes a proxy pod (Envoy Gateway, the deployment controller, the ReplicaSet controller), and refuses a Binding carrying one and a status write that completes them, since a pod carrying them takes the gateway's open egress. The identity group's ValidatingPolicies hold the identities a tenant's namespace acts with, and deny on every environment as well: no External Secrets kind is written there, since each reaches Secrets Manager with the External Secrets controller's role, no token Secret but by Kubernetes' own controllers, since one would let a tenant act as any ServiceAccount in its namespace with a token that does not expire, no pod under any account but the tenant runtime one, on a Pod or in a workload's pod template, but from the operator, Envoy Gateway for its proxy, Kubernetes' workload controllers, the vcluster syncer for the pods it syncs and the vcluster Application for its control plane, with an ephemeral container added to such a pod held to the syncer alone, no RoleBinding naming a subject outside the namespace, since one would hand a tenant's grants on, and no Kyverno policy or exception, since one would set policy for every write there. On the namespace itself, the labels the operator puts there, which say whose it is and the Pod Security level its pods are held to, are the operator's alone to change.

These use the `base/overlays` pattern:

```
addons/<category>/<addon>/
  base/
    kustomization.yaml     → defines resources
    <resource>.yaml        → Kubernetes manifests
  overlays/{development,staging,production}/
    kustomization.yaml     → references ../../base, may add patches
```

A cluster gets what these lists name and nothing else in the directory. `scripts/check-policy-validity.py` holds every Kyverno policy file to them: a file in a group's base has to be rendered for every environment, and one in an overlay's directory for that environment.
