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
    H --> I[Wave 60: Dashboards]
    I --> J[Wave 100: Tenants]
```

| Wave | Category | Components |
|------|----------|------------|
| -1 | Bootstrap | storage-classes, priority-classes, portal-reader |
| 0 | Bootstrap | cert-manager, external-secrets, prometheus-operator-crds |
| 1 | Networking | Cilium, ALB Controller, External DNS |
| 1 | Bootstrap | Secret stores (the ClusterSecretStores) |
| 2 | Bootstrap | metrics-server, reloader |
| 5 | Karpenter | Karpenter (nodes ready before workloads) |
| 10-12 | Security | Kyverno (10), Trivy Operator (11), Falco (12) |
| 13 | CRDs | Argo Workflows CRDs (ahead of the operator chart that declares argoproj.io CRs) |
| 20-23 | Policies | Kyverno PSS (20), Best Practices (21), Supply Chain (22), Networking (23) |
| 21-44 | AI Platform | agent operator (21), Envoy Gateway and Envoy AI Gateway CRDs (40), Envoy Gateway (41), Envoy AI Gateway, its GatewayClass and its seed ExternalSecrets (42), agent-platform CRs (44) |
| 29-34 | Observability | kube-state-metrics (29), Loki (30), Tempo (31), OTel agent + gateways (32), OpenCost (33), grafana-operator (34) |
| 30 | CRDs | Gateway API |
| 40-44 | Operations | Velero (40), VPA (41), Goldilocks + Goldilocks Resources (42), Karpenter Resources (42), Descheduler (43), KEDA (44) |
| 50-52 | Argo Platform | Argo Rollouts (50), Argo Events (51), Argo Workflows (52), Argo Rollouts Resources (51), Argo Workflows Resources (52) |
| 60 | Dashboards | Grafana dashboards, alert rules and datasources, on full-tier clusters; the hub's and the agent platform's alert rules only where those run |
| 100 | Tenants | portal-tenants (the tenant boundary manifests the portal commits) |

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
- **Kyverno policies** — CEL policy kinds (`policies.kyverno.io/v1`): ValidatingPolicies for best-practice and pod-security checks, a MutatingPolicy for adopt-mode load-balancer subnets, and the supply-chain ImageValidatingPolicy, with JSON patch overlays setting `validationActions` per environment

These use the `base/overlays` pattern:

```
addons/<category>/<addon>/
  base/
    kustomization.yaml     → defines resources
    <resource>.yaml        → Kubernetes manifests
  overlays/{development,staging,production}/
    kustomization.yaml     → references ../../base, may add patches
```
