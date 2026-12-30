# EKS GitOps Repository

GitOps configuration for EKS cluster addons, managed by ArgoCD. The EKS ArgoCD addon catalog for the nanohype platform.

**AI clients / agents start here:** [`AGENTS.md`](AGENTS.md). For the stack-wide view, see the [Platform Reference](https://github.com/nanohype/nanohype/blob/main/docs/platform-reference.md).

## Features

- **App-of-Apps pattern** with ArgoCD ApplicationSets for multi-cluster deployment
- **ArgoCD multi-source Helm values** — base values with flat environment-specific deltas
- **Matrix generators** — environment selection from cluster secret labels
- **Sync wave ordering** — the order in which each category's Applications are created, with every Application that renders another's custom resources able to wait for their CRDs
- **Four environments** — development, staging, production (workload clusters), plus hub (the eks-fleet control plane, observability + bootstrap only), each with appropriate sizing and policies
- **Pod Security Admission** — every namespace the catalog creates enforces a Pod Security level, and every rendered pod is admitted at it ([docs/configuration/pod-security.md](docs/configuration/pod-security.md))
- **CI validation** — YAML lint, per-env render → schema → misconfiguration scan, helm-render, policy-admission, pod security, Druid runtime, ApplicationSet schema, sync-wave, and secret-scan gates on every PR

## Companion Repository

This repository is the EKS ArgoCD addon catalog. Infrastructure is provisioned by [landing-zone](https://github.com/nanohype/landing-zone) (OpenTofu/Terragrunt), which deploys ArgoCD and creates the App-of-Apps Application pointing to this repository.

## Forking

This catalog is **vended**: you fork it, point your own hub at your fork, and your edits take effect. No source changes are needed to repoint it.

**How it works.** Every applied ApplicationSet reads its Git source from the cluster, not a hardcoded URL:

```yaml
repoURL: '{{ index .metadata.annotations "gitops/repo-url" }}'
```

`cluster-bootstrap` (in landing-zone) stamps `gitops/repo-url` on the ArgoCD cluster Secret. Set it to your fork and every Application follows. A CI gate (**Fork-safety gate**, `scripts/check-hardcoded-org.py --blocking`) fails the build if a catalog `repoURL` is ever hardcoded — a hardcoded ref would silently keep a fork syncing from upstream while its own edits sat unread.

**Intentionally NOT templated** — these are consumed, not forked, so they correctly point at upstream:

- `nanohype/eks-agent-platform` — the operator's own source/chart. You consume the product; you don't fork it.
- `ghcr.io/nanohype/*` images and `oci://` charts — pulled like any registry.
- The Kyverno keyless-signing identity (`subjectRegExp`) — a signing identity to *verify against*, not a source to sync from.
- Everything under `applicationsets/opt-in/` — not applied by a default install; its org-specific URLs are a documented repoint-before-enabling step (see [`applicationsets/opt-in/README.md`](applicationsets/opt-in/README.md)).

**To fork:** fork this repo → set `gitops/repo-url` on your cluster Secret (via landing-zone) to your fork → optionally repoint the `opt-in/` appsets if you enable them.

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│              ArgoCD (deployed by landing-zone)                     │
├─────────────────────────────────────────────────────────────────────┤
│                    App-of-Apps Application                          │
│                    (points to this repository)                      │
└─────────────────────────────────────────────────────────────────────┘
                                │
                                ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    ApplicationSets                                  │
├─────────────────────────────────────────────────────────────────────┤
│  ├── addons-bootstrap (cert-manager, external-secrets, ...)         │
│  ├── addons-bootstrap-kustomize (storage-classes, priority-classes) │
│  ├── secret-stores (ClusterSecretStores)                            │
│  ├── addons-networking (Cilium, ALB Controller)                     │
│  ├── addons-external-dns (External DNS)                             │
│  ├── addons-karpenter (Karpenter)                                   │
│  ├── addons-security (Kyverno, Trivy, Falco)                        │
│  ├── addons-security-kustomize (Falco's network policy)             │
│  ├── kyverno-policies (PSS, best-practices, networking, ...)        │
│  ├── addons-agent-operator (eks-agent-platform operator)            │
│  ├── gateway-api-crds (Gateway API CRDs)                            │
│  ├── addons-observability (kube-state-metrics, grafana-operator)    │
│  ├── addons-loki / addons-tempo (per-cluster S3 backends)           │
│  ├── addons-otel-agent / addons-otel-gateway[-floor] (telemetry)    │
│  ├── argo-workflows-crds (argoproj.io CRDs)                         │
│  ├── addons-argo-workflows (Argo Workflows + artifact repo)         │
│  ├── addons-ai-platform-kustomize (GatewayClasses)                  │
│  ├── addons-disruption-budgets (PDBs for chart-less addons)         │
│  ├── portal-tenants (tenant boundary CRs)                           │
│  ├── addons-opencost (OpenCost)                                     │
│  ├── addons-operations-helm (VPA, Goldilocks, Descheduler, KEDA)    │
│  ├── addons-operations-kustomize (Karpenter Resources)              │
│  ├── addons-velero (Velero)                                         │
│  ├── addons-ai-platform (envoy-gateway, envoy-ai-gateway + CRDs)   │
│  ├── agent-platform (Tenant/Platform/Budget/ModelGateway CRs)       │
│  ├── addons-argo-platform (Rollouts, Events, Workflows)             │
│  └── dashboards (GrafanaDashboards)                                 │
└─────────────────────────────────────────────────────────────────────┘

Plus opt-in ApplicationSets under `applicationsets/opt-in/` (`apps-tenants`,
`clusters-appset`) — not applied by a default install; see
[`applicationsets/opt-in/README.md`](applicationsets/opt-in/README.md).
```

## Directory Structure

```
eks-gitops/
├── applicationsets/                    # ArgoCD ApplicationSets (see Architecture above)
│   ├── addons-*.yaml                    # one per addon group (bootstrap, networking,
│   │                                    #   security, observability, operations, ...)
│   ├── agent-platform.yaml              # eks-agent-platform CRs (Tenant/Platform/...)
│   ├── kyverno-policies.yaml
│   ├── gateway-api-crds.yaml
│   ├── argo-workflows-crds.yaml
│   ├── secret-stores.yaml
│   ├── dashboards.yaml
│   ├── portal-tenants.yaml           # tenant boundary CRs from the tenants repo
│   │                                 #   (label-gated; repo URL from the cluster Secret)
│   ├── opt-in/                          # NOT applied by default (apps/clusters/portal)
│   └── rendertest/                      # Go tests rendering the template strings the
│                                        #   ApplicationSet controller renders
│
├── addons/                             # Addon configurations
│   ├── bootstrap/{cert-manager,external-secrets,metrics-server,
│   │              prometheus-operator-crds,reloader,secret-stores,
│   │              secret-stores-managed,storage-classes,priority-classes,
│   │              portal-reader}/
│   ├── networking/{cilium,aws-load-balancer-controller,external-dns}/
│   ├── security/{kyverno,trivy-operator,falco,falco-resources}/
│   ├── observability/{loki,tempo,otel-agent,otel-gateway,otel-gateway-floor,
│   │                  grafana-operator,kube-state-metrics,opencost}/
│   ├── operations/{velero,vpa,goldilocks,goldilocks-resources,descheduler,
│   │               karpenter,karpenter-resources,keda}/
│   ├── argo-platform/{argo-rollouts,argo-rollouts-resources,argo-events,
│   │                  argo-workflows,argo-workflows-resources}/
│   └── ai-platform/{agent-platform,envoy-gateway,envoy-gateway-crds,
│                    envoy-ai-gateway,envoy-ai-gateway-crds,
│                    envoy-ai-gateway-seeds,gateway-classes,operator}/
│
├── policies/                           # Kyverno policies (pure Kustomize)
│   └── kyverno/{pod-security-standards,best-practices,networking,
│                identity,supply-chain,tests}/
│
├── catalog/                            # Platform-specific workloads (charts)
│   └── druid/
│
├── contracts/                          # What another repository is held to (JSON)
│
├── dashboards/{base,hub,agent-platform,falco,spokes,velero,opencost,tests}/
│                                       # Grafana dashboards and alert rules, one root
│                                       #   per place a system runs (grafana-operator),
│                                       #   and the series each alert rule is tested on
│
├── scripts/                            # CI gate + validation scripts
│
└── docs/                               # Documentation
```

## Sync Wave Ordering

| Wave | Components | Rationale |
|------|------------|-----------|
| -1 | App-of-Apps root (landing-zone's); bootstrap Kustomize: `storage-classes`, `priority-classes`, `portal-reader` | The root holds everything below; every PriorityClass exists before the first pod that names one |
| 0 | Bootstrap Helm: `cert-manager`, `external-secrets`, `prometheus-operator-crds` | Foundational CRDs |
| 1 | Networking: `cilium`, `aws-load-balancer-controller`, `external-dns`; the ClusterSecretStores: `secret-stores`, `secret-stores-managed` | CNI/ingress + secret backends |
| 2 | Bootstrap continued: `metrics-server`, `reloader` | Cluster essentials |
| 5 | `karpenter` | Nodes must be ready before workloads |
| 10-12 | Security: `kyverno` (10), `trivy-operator` (11), `falco` (12), and the CiliumNetworkPolicy on Falco's port, `falco-resources` (12) | Policy engine before policies |
| 13 | `argo-workflows-crds` | Ahead of the agent operator chart, which renders a WorkflowTemplate |
| 20-23 | Kyverno policies: `kyverno-pss` (20), `kyverno-best-practices` (21), `kyverno-supply-chain` (22), `kyverno-networking` (23), `kyverno-identity` (23) | After Kyverno is ready |
| 21 | The eks-agent-platform operator: `eks-agent-platform-operator` | Operator + CRDs before the agent platform consumes them |
| 29-34 | Observability: `kube-state-metrics` (29), `loki` (30), `tempo` (31), `otel-agent` (32), `otel-gateway` (32), `opencost` (33), `grafana-operator` (34); the Gateway API CRDs: `gateway-api-crds` (30) | After security |
| 40-42 | AI platform: `envoy-gateway-crds` (40), `envoy-ai-gateway-crds` (40), `envoy-gateway` (41), `envoy-ai-gateway` (42), its GatewayClass `gateway-classes` (42) and its seed ExternalSecrets `envoy-ai-gateway-seeds` (42) | After operator + observability |
| 40-44 | Operations: `velero` (40), `vpa` (41), `goldilocks` (42), `goldilocks-resources` (42), `karpenter-resources` (42), `descheduler` (43), `keda` (44) | After observability |
| 44 | The agent platform's CRs: `agent-platform` | After the AI-platform runtime is up |
| 50-52 | Argo platform: `argo-rollouts` (50), `argo-events` (51), `argo-rollouts-resources` (51), `argo-workflows` (52), `argo-workflows-resources` (52) | Application layer |
| 60 | Dashboards: `dashboards` on every full-tier cluster, `dashboards-hub` on the hub, `dashboards-agent-platform` where the agent platform runs, `dashboards-falco` and `dashboards-spokes` on every full-tier cluster but the hub, `dashboards-velero` where Velero keeps backups, `dashboards-opencost` where managed monitoring is enabled | After the systems they chart exist |
| 100 | Tenant boundary: `portal-tenants`; the opt-in ApplicationSets under `applicationsets/opt-in/`, where applied | The boundary manifests declare CRs that need the operator's CRDs and a running operator |

Each Application is named as Argo CD names it, at the wave its ApplicationSet gives it;
in a row spanning several waves, each carries its own. `scripts/check-sync-waves.py`
fails this table, and the one in the architecture overview, when either names an
Application no ApplicationSet generates, leaves one out, or gives one a wave it does not
sync at.

Druid (`catalog/druid/`) has no ApplicationSet in this catalog, so it has no wave here.

A wave orders when Applications are created: the app-of-apps moves to the next wave once
the ApplicationSets in the current one have generated their Applications, not once those
Applications have synced, and each then syncs on its own. So on a new cluster an
Application can sync before the one that installs the CRDs it renders. Each such consumer,
recorded in `CRD_PRECEDENCE` in `scripts/check-sync-waves.py`, carries
`SkipDryRunOnMissingResource=true`, so the rest of its sync applies, and retries without
end (5s doubling to a 3m cap) until the provider has installed them, with `refresh: true`
so that each attempt syncs the newest revision. The gate holds both, holds every retry
without end to refresh, holds the record to what the fleet renders, and fails a rendered
kind that is neither built into Kubernetes nor defined by a CRD some Application installs.
It also fails a PriorityClass a rendered pod names unless the API server creates it or an
ApplicationSet does at a lower wave than the pod's own: the API server refuses to create a
pod whose class it does not have, which is why the PriorityClasses come first, at -1.

## Environment Differences

The hub column is omitted: the fleet-management cluster runs only the bootstrap
and observability stacks, so none of the settings below vary for it.

| Setting | Development | Staging | Production |
|---------|-------------|---------|------------|
| Replicas | 1 | 2-3 | 2-3 |
| Kyverno Mode | Audit | Enforce | Enforce |
| Velero | Disabled | Enabled | Enabled |
| Karpenter CPU | 50 | 75 | 200 |
| Loki Retention | 7d | 30d | 90d |
| Falco Memory Limit | 1Gi | 2Gi | 4Gi |

## Prerequisites

Every binary `task validate` invokes. Installing a subset leaves the repo's own
validation unable to run, so the list is the whole set rather than the common
ones:

- [task](https://taskfile.dev/installation/) >= 3.0 — the runner
- [kustomize](https://kubectl.docs.kubernetes.io/installation/kustomize/) >= 5.0 — overlay builds
- [helm](https://helm.sh/docs/intro/install/) >= 3.0 — chart rendering
- [yamllint](https://yamllint.readthedocs.io/) >= 1.0 — `lint:yaml`
- [kubeconform](https://github.com/yannh/kubeconform) — `validate:appset-schema`, `scan`
- [kyverno](https://kyverno.io/docs/kyverno-cli/) — `validate:policy-admission`, `validate:policy-validity`
- [trivy](https://trivy.dev/) — `scan`
- [go](https://go.dev/dl/) >= 1.26 — `validate:appset-render`, `validate:pod-security`, `validate:match-conditions`
- [zizmor](https://docs.zizmor.sh/) — `validate:workflows`
- [shellcheck](https://www.shellcheck.net/) — `lint:shell`
- [kind](https://kind.sigs.k8s.io/), kubectl, Docker and GNU `timeout` (`gtimeout`
  from Homebrew's coreutils on macOS) — `validate:digest-rewrite`, which is outside
  `task validate` because it runs a cluster
- Python at the version `.python-version` pins, with the packages `requirements.txt`
  locks — PyYAML for the gates under `scripts/`, `coverage` for `validate:gate-tests`,
  `yamllint` for `lint:yaml`, `zizmor` for `validate:workflows`. `task install`
  checks that `python3` is that release and installs them into it with
  `python3 -m pip install --require-hashes -r requirements.txt`, the install CI
  runs. It then downloads the Go modules `validate:appset-render` builds against.

CI pins the versions of kyverno, kubeconform, trivy, gitleaks, shellcheck, kind and
kubectl it downloads, and the kind node image by digest;
those pins are in the `env:` block at the top of `.github/workflows/ci.yml` and
are the versions a local run is expected to match. `task validate` shells out to
whichever build is on `PATH`, so a different major can fail in ways the pinned
one does not.

Infrastructure prerequisites (deployed by landing-zone):

- ArgoCD and App-of-Apps root Application
- EKS cluster with IRSA and cluster secret labels

## Commands

```bash
task                          # Show all available tasks
task install                  # Install the gates' Python packages and Go modules
task lint:yaml                # Lint all YAML files
task lint:python              # Lint and format-check the gate scripts
task typecheck                # Typecheck the gate scripts
task docs                     # Check every path, target and citation the docs name, and the tree above
task kustomize:build          # Build all overlays (all environments)
task kustomize:build:env      # Build overlays for ENVIRONMENT (default: development)
task validate                 # Run every gate the Taskfile's validate target aggregates (CLAUDE.md lists them)
task render                   # Render manifests to rendered/ directory
task clean                    # Remove rendered output
```

## Documentation

- [Architecture Overview](docs/architecture/overview.md)
- [Environment Configuration](docs/configuration/environments.md)
- [Adding Addons](docs/configuration/adding-addons.md)
- [Contributing](docs/development/contributing.md)
- Runbooks
  - [Troubleshooting](docs/runbooks/troubleshooting.md)
  - [Addon Sync Stuck or Degraded](docs/runbooks/addon-sync-degraded.md)
  - [Rolling Back an Addon](docs/runbooks/rollback.md)
  - [Druid Operations](docs/runbooks/druid-operations.md)
  - [AI Platform — Budget, Kill-Switch, and Model Access](docs/runbooks/ai-platform-budget-killswitch.md)
  - [Render-Gate Failures on PRs](docs/runbooks/render-gate-failures.md)

## License

[Apache 2.0](LICENSE)
