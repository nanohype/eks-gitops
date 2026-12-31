# CLAUDE.md — eks-gitops

## Overview

EKS-specific GitOps configuration for ArgoCD addon lifecycle management. Companion to [landing-zone](https://github.com/nanohype/landing-zone) (OpenTofu/Terragrunt infrastructure).

## Directory Structure

```
applicationsets/       → ArgoCD ApplicationSets (App-of-Apps pattern)
addons/                → Addon configurations
  <category>/<addon>/
    # Helm addons (majority):
    values.yaml            → Base Helm values (all environments)
    values-development.yaml → Development delta overrides
    values-staging.yaml    → Staging delta overrides
    values-production.yaml → Production delta overrides
    # Kustomize addons (those shipping manifests this repo authors):
    base/                  → Kustomization + resource manifests
    overlays/{development,staging,production}[,hub]/
                           → Environment-specific kustomization.yaml
policies/              → Kyverno CEL policies (policies.kyverno.io/v1): ValidatingPolicies, a MutatingPolicy and the supply-chain ImageValidatingPolicy (pure Kustomize, base/overlays)
catalog/               → Platform-specific workloads (Druid)
```

## Key Conventions

### Sync Waves
Applications are created in order: bootstrap (-1 to 2) → networking (1) → karpenter (5) → security (10-12) → argo-workflows CRDs (13) → policies (20-23) → observability (29-34) / gateway-api CRDs (30) → operations (40-44) / ai-platform (21-44) → argo-platform (50-52) → apps (50-60) → tenants (100).

`scripts/check-sync-waves.py` holds this table in `BANDS` and asserts it; treat that as the source of truth. The same script holds the order above to it, with the validator agent's checklist, the add-addon command and the architecture overview's diagram, and fails any of them that leaves a band out, names one `BANDS` does not have, or gives one another range. It fails the order or the diagram, too, where a band stands after one created later, and the diagram where a node gives no wave or an arrow does not run from one node to the next. ai-platform's band is wider than its anchor because two auxiliary ApplicationSets deploy around the category's own — the operator ahead of it, so its CRDs precede everything that renders one of its kinds, and the agent CRs after it. karpenter is the one documented cross-band exception, catalogued under operations but deploying after the CNI and ahead of security. The README's and the architecture overview's wave tables name every Application as Argo CD names it, and the same script fails either when it leaves one out, names one no ApplicationSet generates, or gives one another wave. bootstrap's band opens ahead of its Helm charts because `addons-bootstrap-kustomize` creates the PriorityClasses that bootstrap's own controllers name.

The tenants band sits alone at the end: `portal-tenants` applies the tenant boundary
manifests the portal commits to the tenants repo, and those declare CRs that need both
the operator's CRDs and a running operator to reconcile them.

A wave orders when Applications are created, not when they finish syncing: the app-of-apps moves on once an ApplicationSet has generated its Applications, and each then syncs on its own. So an Application that renders a kind whose CRD another Application installs can sync first on a new cluster. `CRD_PRECEDENCE` in `scripts/check-sync-waves.py` records every such consumer, and the gate holds each one to three things: it is created after its provider, it carries `SkipDryRunOnMissingResource=true`, so the rest of its sync applies, and it retries without end (`limit: -1`, 5s doubling to a 3m cap), because automated sync does not retry a revision whose last sync failed, so a consumer whose retries ran out would stay failed until the next commit. Every retry without end also sets `refresh: true`, and the gate holds every ApplicationSet to that: such an operation never finishes, and without refresh each attempt re-syncs the revision that failed, so a commit that fixes it is never tried. `check-sync-waves.py --rendered` derives the same edges from every Helm unit and in-tree source the fleet renders and fails on any the record lacks or overstates. It also fails a rendered kind that is neither built in nor defined by a CRD an Application installs, because such a kind syncs into "no matches for kind" on every cluster while every schema check passes it; the built-in kinds come from `scripts/builtinkinds`, which reads them out of client-go's scheme and the API server's two chained groups (CustomResourceDefinition, APIService) at the version its `go.mod` pins. It fails a PriorityClass a rendered pod names, too, unless the API server creates it (`system-node-critical`, `system-cluster-critical`) or an ApplicationSet at a lower wave than the pod's own does, because the API server refuses to create a pod whose class it does not have. CRD-only Applications sit immediately ahead of the first thing that renders one of their kinds, not inside a consumer's band. A controller that merely *watches* a CRD is not a consumer for this purpose — it retries until the kind exists.

### Helm Values Pattern
Helm addons use a flat directory with ArgoCD multi-source. Each addon has `values.yaml` (base) plus `values-{env}.yaml` (delta only). The environments are `development`, `staging`, `production` and `hub`; the first three are the spoke clusters every addon reaches, while `hub` covers the fleet-management cluster, which runs the bootstrap and observability stacks only. ApplicationSets reference them via:
```yaml
helm:
  valueFiles:
    - $values/{{ .path }}/values.yaml
    - $values/{{ .path }}/values-{{ index .metadata.labels "environment" }}.yaml
```
Environment-specific values files contain ONLY differences from base — not a full copy.

### Kustomize Addons
Which style an addon uses follows from what it delivers, not from a list. An
addon that configures an upstream Helm chart carries flat values; an addon that
ships manifests this repo authors carries `base/` plus per-environment overlays,
each with its own `kustomization.yaml`. Kyverno policies take the same shape
(resources plus JSON patches setting `validationActions`).

To see which addons are on the Kustomize side:

```bash
find addons -mindepth 3 -maxdepth 3 -type d -name base | sed 's|/base||'
```

### ApplicationSet Generator
Most ApplicationSets use a `matrix` generator combining `clusters` selector with a `list` of addons. Two template styles: Helm multi-source (for Helm addons with `$values` ref) and single-source with Kustomize path (for Kustomize addons and policies). Environment is read from cluster secret labels: `{{ index .metadata.labels "environment" }}`.

### Pod Security
Every namespace the catalog creates enforces a Pod Security Standards level through Pod Security Admission, and warns and audits at `restricted`. Each label pins `v1.36`. The level is `baseline`, except `privileged` for falco, otel-agent, trivy-system and velero, whose node agents need host access.

The labels go on through `managedNamespaceMetadata`, set where the namespace is set:
- a literal level in a single-namespace template;
- each element's `podSecurity`;
- a `templatePatch` where an ApplicationSet also holds a kube-system element, which stays unlabelled.

A namespace whose Namespace object the catalog ships is labelled on that object alone: grafana-operator, cilium-secrets and eval-runner. `scripts/check-pod-security.py` holds all of it. See `docs/configuration/pod-security.md`.

## Making Changes

### Modifying addon values
**Helm addons:** Edit `values.yaml` for base changes, `values-{env}.yaml` for environment-specific deltas.
**Kustomize addons:** Edit resources in `base/` for base changes, overlay `kustomization.yaml` for environment-specific patches.
Run `task validate` to verify.

### Adding a new addon
**Helm:** Create `addons/<category>/<name>/` with `values.yaml` + the three spoke `values-{env}.yaml` files, plus `values-hub.yaml` if the addon deploys to the fleet hub. Add to the appropriate Helm ApplicationSet, with its namespace's Pod Security level (`podSecurity`, `baseline` unless its pods need host access).
**Kustomize:** Create `addons/<category>/<name>/base/` + the three spoke overlay directories, plus `overlays/hub/` if the addon deploys to the fleet hub. Add to the appropriate Kustomize ApplicationSet.
**Either:** an addon that renders a kind whose CRD another addon installs is a CRD consumer: record the edge in `CRD_PRECEDENCE` in `scripts/check-sync-waves.py`, and give its ApplicationSet `SkipDryRunOnMissingResource=true` and the consumer retry. `task validate:sync-waves` fails until both are there. Every addon's Application also goes in the README's and the architecture overview's wave tables, at its wave, and its directory in the README's directory tree and AGENTS.md's list of what its category holds: `task validate:sync-waves` and `task docs` fail until it is.
Categories: `bootstrap`, `networking`, `security`, `observability`, `operations`, `ai-platform`, `argo-platform`.
See `docs/configuration/adding-addons.md` for full guide.

### Adding a new policy
1. Create policy YAML in `policies/kyverno/<group>/base/`
2. Add to base kustomization.yaml resources list: `task validate:policy-validity` fails a policy file that an environment it is for does not render
3. Overlay patches set `validationActions` per environment (`[Audit]` development, `[Deny]` staging/production)

A policy that holds a boundary rather than a practice, who may write something rather than how a
workload is shaped, goes in the `networking` group instead: its base sets `[Deny]` and its overlays
patch nothing, because a development cluster's tenants are tenants. `task validate:policy-admission`
fails an overlay that renders it at anything but Deny.

### Adding a board or an alert rule group
`applicationsets/dashboards.yaml` delivers one kustomize root per generator, and a board or rule group goes in the root that lands where the system it reads runs. One for a system every full-tier cluster runs goes in `dashboards/base/`. One for a system that runs on some clusters only goes in a root that lands just there: `dashboards/hub/` for the portal and the vend pipeline, `dashboards/agent-platform/` for eks-agent-platform, `dashboards/falco/` for Falco, `dashboards/spokes/` for the other systems every spoke runs and the hub does not, `dashboards/velero/` where Velero keeps backups and `dashboards/opencost/` where managed monitoring is enabled. Elsewhere a board has none of its system's series to chart, and an `absent()` rule pages for a system that is not there. Each board and group names the Applications whose series it reads in its `nanohype.dev/system` annotation, comma-separated and named as the sync-wave tables name them. `scripts/check-dashboard-placement.py` fails a root that lands where one of them does not run, or misses a full-tier cluster running them all. It also fails a root that lands past the full tier, and an object two roots deliver to one cluster. Its `EXTERNAL` records what something outside this catalog runs, and where, such as the hub's Cilium, and its `UNINSTALLED` a board whose system nothing installs, which names none. A rule group sits in its root's `alerting/` directory, the one place the alert gates look: they fail one rendered from anywhere else, and one that lands where the routing tree in `dashboards/base` does not.

## Validation Commands

```bash
task install                       # the locked Python packages, hash-checked, into python3 at the .python-version release; then the Go modules of the render harness, the Pod Security evaluator, the built-in kinds lister, the alert rule evaluator and the match-condition tests
task lint:yaml                     # YAML lint all files
task lint:shell                    # shellcheck the shell gates and harnesses under scripts/
task lint:python                   # ruff's rules and its formatter over scripts/, tests included
task typecheck                     # mypy over scripts/, tests included
task docs                          # every repo path and task target the markdown names resolves, every quoted citation's file holds its text once, none cites a line number, the README's directory tree lists what the tree holds, and AGENTS.md's list names every addon
task kustomize:build               # Build all overlays (all environments)
task kustomize:build:env           # Build overlays for ENVIRONMENT (default: development)
task validate                      # Every gate below, in order
task render                        # Render manifests to rendered/ (overlays, the roots every cluster renders alike, the druid chart)
task scan                          # kubeconform + trivy config gates over rendered/
task clean                         # Remove rendered output

# The individual gates `task validate` runs
task validate:helm-render          # Helm-template every addon against its appset-pinned chart + per-env values
task validate:appset-schema        # kubeconform over applicationsets/
task validate:appset-render        # Render the appset template strings (Karpenter patch, bucket injection, ai-platform prune templatePatch, budget-read severity)
task validate:sync-waves           # The documented creation order, the four documents that restate its bands held to them, the README's and the overview's wave tables held to the catalog, every CRD consumer able to wait for its CRDs, every retry without end refreshing, the consumer record held to the fleet's renders, every rendered kind built in or installed, and every PriorityClass a pod names created before it
task validate:render-determinism   # Every source rendered twice per environment renders the same objects, but for those listed with what removes them
task validate:values-keys          # Every key an addon's values files set is one its pinned chart declares or reads, but for those listed with what removes them
task validate:disruption-budgets   # Every PodDisruptionBudget the fleet renders allows an eviction at the fewest pods it covers, covers a pod, and shares none
task validate:cilium-policies      # Every CiliumNetworkPolicy the catalog writes selects pods that exist, admits only the node and the workloads it names, and opens only ports those pods serve
task validate:node-images          # Every EC2NodeClass the fleet renders boots a pinned Bottlerocket release, one per environment, none newer than the environment before it
task validate:label-values         # Every k8s label value satisfies the API server's grammar
task validate:policy-admission     # Prove no addon is denied by the Deny-tier Kyverno policies (+ exclusion-list parity, the networking and identity groups' boundary policies denying on every tier, and no Kyverno setting admitting unread a write a policy judges)
task validate:policy-validity      # Every rendered policy overlay is one Kyverno will accept, and every policy file is rendered for each environment it is for
task validate:pod-security         # Every namespace the catalog creates enforces a Pod Security level, and every rendered pod is admitted at it
task validate:match-conditions     # Each tested policy's match conditions, run as the API server runs a webhook's, decide the distinct old and new objects its match-conditions.yaml names as it says
task validate:druid-runtime        # The catalog's Druid chart renders what Druid needs to run: whole properties lines, numbers where Druid binds one, the peon log container, the root log level, TLS hosts
task validate:externalsecret-keys  # Each ExternalSecret names its remote secret once, and the delivering appset patches it
task validate:secret-store-refs    # Every secret-store reference names the one store this catalog declares, the store admits no agent-platform tenant's namespace, and the published contract states it
task validate:directory-manifest-size # Every directory-source Application fits the repo-server's combined-manifest ceiling
task validate:lb-scheme-inputs     # Every input the AWS LB Controller decides a scheme on is one the injection policy reads
task validate:dashboards           # grafana.com dashboards exist at their pinned revision and are AMG-saveable
task validate:dashboard-placement  # Every board and alert rule group lands where the systems it reads run, and on every full-tier cluster running them
task validate:athena-panel-columns # Every column a CUR panel names is one the export delivers
task validate:alert-rule-tests     # Every alert rule runs on Prometheus's engine against its tests in dashboards/tests, and fires where they say and nowhere else
task validate:rate-denominators    # No ratio divides by a rate floored or filtered above zero, which reads a quiet window wrong or not at all, and no tile keeps showing one after its window empties
task validate:fork-safety          # No hardcoded catalog repoURL in applied ApplicationSets (report-only locally)
task validate:workflow-id-masking  # Every AWS account id / role ARN a workflow reads is a secret, masked first by the vendored mask-aws-ids.sh
task validate:log-volume-budget    # Loki declares the fraction at which it stops ingesting, and the alert leads it
task validate:falco-rule-floor     # Every Falco rule set installed on a node is one Falco actually loads
task validate:falco-floor-alarm    # Falco's event records and rule-match counter reach CloudWatch the way landing-zone's floor page and ticket read them (contracts/falco-floor-page.json, contracts/falco-floor-alarm.json)
task validate:empty-corpus         # No gate reports success over a corpus that is not there
task validate:image-vulnerabilities # Every fixed CRITICAL in a rendered image is acknowledged (not in `task validate` — see below)
```

### Local `task validate` is a subset of CI

`task validate` runs the structural gates (lint, typecheck, kustomize build, helm-render,
ApplicationSet schema, sync-wave ordering, render determinism, values keys, disruption budgets,
Cilium policies, node images, appset render, policy-admission,
the policies' match conditions, pod security, the Druid runtime, secret-store references, directory-source sizes, board placement,
load-balancer scheme inputs,
the alert rule tests, the ratios' divisors, dashboards, fork-safety, workflow account-id masking). CI runs those plus
several gates that have **no local `task` target**, and one that has a target
but is deliberately outside the aggregate, so a clean `task validate` is
necessary but not sufficient:

- **Zero-placeholder gate** — `scripts/no-placeholders.sh` (CI job `placeholders`)
- **Renovate config schema + manager-default drift** —
  `renovate-config-validator` and `scripts/check-renovate-defaults.mjs`, both
  CI-only because both need the Renovate package installed. That is minutes per
  invocation and needs the network, so it fails the hermetic-and-fast bar a local
  target has to meet; the `renovate-coverage` job installs the package once and
  runs both against it. `check-renovate-coverage.py` covers the overlapping half
  locally: it compiles every `matchStrings` regex out of the shipped config, so a
  manager Renovate would discard as malformed fails there too. What only the
  validator catches is an unknown or misspelled Renovate KEY, which is why it
  still runs somewhere.

  Neither catches a manager that is spelled correctly and reads nothing. A
  manager on `enabledManagers` is one Renovate RUNS; which files it opens is
  `managerFilePatterns`, and a pattern naming a path this repo does not have is
  valid config that opens nothing — the schema is fine, no lookup is attempted so
  the Dependency Dashboard shows no failure, and the only symptom is a version
  that stops moving. So `check-renovate-coverage.py` matches every pin against
  the patterns of the manager it is attributed to, per customManager rather than
  against a pool.

  A manager configuring no `managerFilePatterns` runs on the `defaultConfig`
  shipped inside the Renovate package, which no offline gate reads.
  `scripts/renovate-manager-defaults.json` transcribes it and
  `check-renovate-defaults.mjs` re-resolves every entry against the package, so a
  stale transcript fails the build rather than certifying pins against a pattern
  Renovate does not use. Re-record it with
  `node scripts/check-renovate-defaults.mjs --write`.

  That script needs a Node satisfying the package's own `engines.node`: Renovate
  uses language features newer than some runtimes ship, and below the floor it
  throws while loading, so a job inheriting the runner's Node refuses on every
  run — and a gate that always refuses gates nothing. `.node-version` at the repo
  root is the pin the `renovate-coverage` job installs from, watched by the
  `nodenv` manager like every other pin here. The script asserts the floor in
  both directions: a runtime below it cannot run (exit 2), and a `.node-version`
  below it is a finding (exit 1), so the next CI run failing is reported by the
  run before it.

  The same script hands every lock file the pip-compile manager reads to the
  package's own `extractHeaderCommand`. The manager rebuilds the compile command
  from that header, and one carrying an option it does not support is skipped
  with a warning and nothing else, so every distribution in the file stops
  moving. A header the reader rejects fails the job instead.
- **Kyverno unit tests + verify-images signing-identity contract** —
  `scripts/kyverno-test.sh policies/kyverno/tests` and
  `scripts/check-image-verification.py` (CI job `kyverno`). The harness refuses
  a test that names one object under two operations before the suite runs: a
  row on an operation its policy stopped matching passes as Excluded beside a
  row that evaluated the same object. After the run it fails a pair its policy
  only ever printed as Excluded, since the CLI passes such a row whatever it
  expected. The exception is a pair the test lists in an excluded.yaml beside
  it (`policies/kyverno/tests/tenant-external-secrets/deny-tenant/excluded.yaml`),
  which asserts the policy does not see the object: a listed pair the policy
  evaluated, or one no row printed, fails. The verify-images
  cases verify real signatures, so the suite needs the network, and a run that
  meets a transport failure on every attempt exits 2 rather than 1. Each run is
  bounded with GNU `timeout` (`gtimeout` from Homebrew's coreutils on macOS),
  which sends it TERM at the bound and KILL a grace period later if it is still
  going, and a run either signal ends counts as a transport failure. The
  contract gate renders each supply-chain overlay, so it needs kustomize.
- **Digest pin under real admission** — `scripts/check-digest-rewrite.sh`
  (CI job `digest-rewrite`; locally `task validate:digest-rewrite`, outside the
  aggregate because it brings up kind and needs Docker, GNU `timeout` and the
  network). The Kyverno CLI never runs the mutating webhook that pins a verified
  tag to its digest, so this is the only gate that observes the pin. A transport
  failure inside verification refuses with the policy's own identity message, so
  every refusal, of a release-signed submission or a branch-signed one, is
  decided on the API server's message and the admission controller's log
  together. Three causes exit 2 rather than 1: a transport failure named in
  either, reported as the link it broke (kubectl's request to the API server,
  the API server's call to Kyverno's webhook, or the verifier's reads of the
  registry, the Sigstore trusted root and Rekor); an admission controller log
  that cannot be read; and a refusal carrying the identity message with no
  `image verification failed` line in that log, which a failed verification
  always writes. A kubectl request that returns an answer runs under
  `--request-timeout`. A wait runs to its own `--timeout` under GNU `timeout`
  set above it, because `--request-timeout` ends a watch connection whether or
  not it is answering. kind and helm run under GNU `timeout`. Both gates make
  the requests and hand what came back to `scripts/verdicts.py`, which holds
  every verdict on that path: the one transport-failure pattern, a refusal's
  cause, the identity and pin outcomes, the Deployment's stored template, a
  run's retry and its outcome, and what a GNU `timeout` status of 124 or 137
  means. `scripts/tests/test_verdicts.py` covers every line and branch of it,
  and `scripts/tests/run.py` fails a run that leaves one uncovered.
  `scripts/tests/test_digest_rewrite.py` drives each of the gate's steps, and
  `scripts/tests/test_digest_rewrite_run.py` runs the script whole against
  stand-ins for kind, helm, kubectl and kustomize. That holds its main body
  too: every tree shape it refuses before a cluster exists, the loop over every
  overlay, and the exit status the outcome earns.
- **Secret scan** — gitleaks over the working tree (CI job `secrets`)
- **Pods name ServiceAccounts that exist** — `scripts/check-serviceaccount-bindings.py`
  (CI job `serviceaccount-bindings`)
- **The catalog's own CRs are admissible** — `scripts/check-platform-crs.py`
  (CI job `platform-crs`)
- **A catalog source reads its revision, never pins one** —
  `scripts/check-catalog-revision.py` (CI job `catalog-revision`)
- **Alert coverage** — `scripts/check-alert-coverage.py`, which runs inside the
  `dashboards` job alongside the locally-available dashboard and Athena gates
- **Burn-rate budget claims** — `scripts/check-burn-rate-budgets.py`, in the same
  `dashboards` job. A burn-rate summary is the alert title, and the budget figure
  in it is prose nothing parses, so a rule can name a figure its own expression
  does not spend while every rule-level validation passes. The figure is derived
  rather than listed: burn factor times long window over the SLO window, with the
  factor and window read from the rule's expression and the SLO window from the
  dashboard panel measuring the same selector — out of the render, so it is a
  panel a cluster receives rather than a file on disk, and out of a root that
  lands wherever the rule's own root does. A rule whose selectors no such
  delivered panel measures is a finding, because a figure compared to nothing is
  how the last wrong one survived. The figure has no independent existence:
  there is no constant to correct and none in the summary that anything trusts
- **Load-balancer scheme inputs** — `scripts/check-lb-scheme-inputs.py`, in the
  `kyverno` job. `inject-adopt-lb-subnets` injects private or public subnet ids
  according to the scheme it believes a load balancer will have, and reading one
  annotation per object kind made that belief a pattern: a second spelling of the
  same thing, `aws-load-balancer-internal`, is still honoured and still ahead of
  the controller's default, so a Service setting only that one was internet-facing
  to the controller and internal to the policy. Adding the second annotation fixes
  the instance and not the next one, so the population is derived instead: the
  gate reads `buildLoadBalancerScheme` (Service and Ingress) and
  `IsServiceSupported` in the controller source at the version the chart pin
  installs, follows the functions they call, and requires every symbol those
  bodies consult to be recorded in `scripts/lb-scheme-inputs.json` as READ with a
  string the policy must contain, UNREAD with the reason it cannot be consulted,
  or PLUMBING with the reason it decides nothing. A symbol that is none of those
  fails `--sync`. The record is keyed on the chart pin, so moving the controller
  fails the blocking half; `--live` re-derives from source and re-renders the
  chart on the schedule, because a controller can grow an input between bumps
- **Directory-source manifest sizes** — `scripts/check-directory-manifest-size.py`,
  in the `appsets` job beside the offline chart-provenance half. The repo-server
  refuses to generate a directory-type Application whose combined manifest files
  exceed `--max-combined-directory-manifests-size`, and the Application then
  reports `ComparisonError` with `Unknown` in the sync column — quieter than
  `OutOfSync`, and the symptom arrives waves later as whatever workload needed
  the kind that never installed. A source with a `path` is not automatically a
  kustomize directory: ArgoCD takes an explicit `helm`/`kustomize`/`plugin`/
  `directory` block at its word and otherwise classifies by what the directory
  holds, so the population is derived by running that decision over the tree
  rather than from a list, and a kustomization deleted out of an overlay
  reclassifies that source into the corpus. The ceiling is not derivable here —
  it is a repo-server flag, and this catalog installs no ArgoCD — so it is gated
  rather than derived: `contracts/repo-server.json` records what the host must be
  configured for, and the repository that configures the repo-server is where the
  two are held equal. Sizes in `scripts/directory-sources.json` are keyed on
  (repoURL, targetRevision, path), so a pin cannot move without its measurement
  going stale and failing the blocking gate on the pull request that moves it
- **Image vulnerabilities** — `scripts/check-image-vulnerabilities.py` (CI job
  `image-vulnerabilities`). The one with a target of its own,
  `task validate:image-vulnerabilities`, kept out of the aggregate because it
  pulls every image the pinned charts and the catalog's own charts render. Blocking on a CRITICAL
  with a published fix that `image-advisories.yaml` does not acknowledge; HIGH is
  counted and printed. An entry may carry `review_by: YYYY-MM-DD`, and the gate
  fails it from the day after that date (UTC), so an acknowledgement resting on
  an exposure argument is re-read rather than kept. Every run scans a
  digest-pinned end-of-life image first
  and requires its known CRITICALs back, so a clean result is a result rather
  than a scanner with no database. A scan a registry refuses with a 429 or a
  5xx is run again after a backoff, up to `SCAN_ATTEMPTS` invocations; an image
  that still does not scan exits 2, named with the end of trivy's stderr
- **Render → render-assert → kubeconform → `trivy config`** (CI job `validate`);
  locally this is `task render` then `task scan`, not part of `task validate`.
  `scripts/kubeconform-scan.sh` runs the scan again after a backoff, up to
  `ATTEMPTS` runs, while schemas that raw.githubusercontent.com did not hand over
  are all that is wrong with it, and exits 2 rather than 1 when the last run is
  not given them either

Fork-safety runs in both places but differently — the same split the Taskfile
documents: `task validate` runs it report-only, CI runs it `--blocking`.

## Relationship to Parent Repo

- This is the EKS ArgoCD addon catalog for the nanohype platform
- `landing-zone` (OpenTofu) deploys ArgoCD and creates the App-of-Apps Application pointing to this repo
- Bootstrap addons (cert-manager, external-secrets, etc.) are managed by this repo at wave 0
- Cluster secret labels (set by landing-zone cluster-bootstrap) drive environment selection in ApplicationSets

## CI

- PR and push to main trigger `.github/workflows/ci.yml` (lint → validate per environment → PR summary)
- The validate job renders every environment's overlays, the roots every cluster renders alike and the druid catalog chart, then gates the rendered output. Its render step and the diff workflow's list those roots, where `task render` takes them from `scripts/kustomize-roots.py`, and `scripts/tests/test_kustomize_roots.py` holds both lists to what that script prints. A catalog chart is rendered through `scripts/catalog.py`, with the tenant inputs in `catalog/<name>/ci-values.yaml`; `task render` and `check-serviceaccount-bindings.py` render it the same way. The gates: render-assert (no unfilled sentinels), kubeconform strict (native schemas + datreeio CRDs-catalog, each read at a commit the shared `scripts/kubeconform-scan.sh` pins, no ignore-missing-schemas), and `trivy config` (misconfiguration scan, MEDIUM+ hard-fails; scoped justified exceptions live in `.trivyignore.yaml`)
- Standalone jobs on every PR: `helm-render` (templates every addon against its appset-pinned chart, under the release Argo CD installs it as, with base + each env's values — a key the chart's schema rejects fails here, not fleet-wide at sync — and holds the sync-wave gate's CRD-consumer record to what the fleet renders, and every kind it renders to one the API server serves, and every PriorityClass a pod names to one created before it, `check-sync-waves.py --rendered`, and renders every source twice, `check-render-determinism.py`, so a chart that generates a seed or a certificate at render time, and so a new one at every repo-server render, fails unless `NONDETERMINISTIC` lists it with what removes it, and probes every key the values files set, `check-values-keys.py`, so a key the pinned chart neither declares nor renders differently for, which helm accepts wherever no schema forbids it, fails unless `UNREAD` lists it with what removes it, and holds every PodDisruptionBudget the fleet renders to the disruption controller's arithmetic, `check-disruption-budgets.py`, so a budget that allows no eviction at the fewest pods it covers, covers no pod, or shares a pod with another fails here instead of stalling a node drain, and every CiliumNetworkPolicy the catalog writes to the pods the fleet renders beside it, `check-cilium-policies.py`, so a selector or a peer no pod carries, an entity past the node, port 0 or a port its pods do not serve fails here instead of refusing a caller with no error anywhere, and every EC2NodeClass the fleet renders to one alias naming a Bottlerocket release, one release per environment, development at or ahead of staging and staging at or ahead of production, `check-node-images.py`), `policy-admission` (renders the whole fleet into its real destination namespaces and runs `kyverno apply` against the Deny-tier best-practice/pod-security policies, so an addon landing in a namespace the policies don't exclude fails here instead of being denied at admission on a vended enforce cluster — also asserts all six exclusion lists stay identical, that every namespace the fleet lands a workload in is on that list, that each overlay carries its tier's `validationActions`, that the networking and identity groups' boundary policies deny in every environment, that no filter in Kyverno's rendered ConfigMap admits unread a kind a policy judges and no other setting there lets a writer past them, which neither `kyverno test` nor `kyverno apply` would show, that no validation refuses a ReplicaSet, through which a Deployment older than Deny rolls out, and that a deliberately non-compliant canary is denied by every validation, which is what proves the run evaluated anything), `pod-security` (renders every ApplicationSet element's namespace metadata as the ApplicationSet controller does through the Go program in `scripts/podsecurity`, holds every source of a namespace's Pod Security labels to one set, and evaluates every pod template the fleet renders, in every environment, with `k8s.io/pod-security-admission` at its namespace's level, plus the runtime pods a level must keep admitting), `druid-runtime` (renders the catalog's Druid chart for every environment and holds what Druid needs from it: every runtime.properties line whole, a whole number wherever Druid binds a property as one, the peon container Druid reads a task's log from, a root log level at info or coarser, and, while Jetty's strict SNI host check is on, a Host the certificate names on every HTTPS probe and no peon, since the overlord reaches peons at their pod IP), `appsets` (ApplicationSet schema, plus the sync-wave gate's offline half: the documented creation order, the four documents that restate the bands held to `BANDS`, the README's and the architecture overview's wave tables naming every Application at the wave it syncs at, and every recorded CRD consumer created after its provider with `SkipDryRunOnMissingResource=true` and the consumer retry, and every retry without end set to refresh), `appset-render` (renders every template string an ApplicationSet carries the way the ArgoCD ApplicationSet controller does — Go text/template + sprig, `missingkey=error`: the Karpenter EC2NodeClass patch against fixture create/adopt/legacy cluster Secrets, the argo-workflows/loki/tempo bucket injection against with- and without-bucket fixtures, the `addons-ai-platform.yaml` prune `templatePatch` against every element plus both `autoPrune` arms, and the dashboards ApplicationSet's `AgentBudgetSpendUnreadable` severity, `ticket` on hub, development and staging and `page` on every other label, a missing, empty or unknown one included — so a control-flow edit that breaks a per-cluster render, or a prune nobody meant to change, fails here instead of at sync), `secrets` (gitleaks over the working tree), plus the dashboard gates (whose job also runs every alert rule against its tests in `dashboards/tests` on Prometheus's engine, through `scripts/promrules` at the version its `go.mod` pins, `check-alert-rule-tests.py`), fork-safety, and Kyverno policy gates
- `charts` (Pinned chart archives) runs `scripts/render-addons.py --fetch` and keeps every pinned chart archive, each beside a `.sha256` record of the digest it was verified against, in an Actions cache of `~/.cache/eks-gitops/charts` keyed on `applicationsets/*.yaml` and `scripts/registry.py`. The cache is restored and saved as separate steps, and the save runs whatever the fetch did: a complete set goes under that key, and a set a failed fetch left incomplete under a `charts-partial-` key carrying the same pins hash, the run and its attempt. No incomplete set's key begins with the key the rendering jobs restore, so the prefix match a restore falls back to cannot hand one a partial set; the `charts` job's own restore-keys take the newest partial set for the same pins first. Requests to `public.ecr.aws` are spaced by `REQUEST_SPACING_SECONDS` in `scripts/registry.py`, above ECR Public's one-pull-a-second anonymous quota. `charts` and `image-vulnerabilities`, the two jobs that read `public.ecr.aws` in bulk, first assume the role the `ECR_PUBLIC_PULL_ROLE_ARN` repository secret names over GitHub OIDC and log in to `public.ecr.aws`, so ECR Public meters their pulls by that role's AWS account rather than by the runner's shared address; a run for a pull request from a fork, or with the secret unset, skips the login and reads anonymously. The ARN carries an AWS account id and this repository's Actions logs are public, so it is a secret (a variable is printed unmasked), at repository level (the role trusts this repo's `pull_request` and `ref:refs/heads/main` OIDC subjects, and an environment would change the subject); the first step that receives it runs the vendored `scripts/mask-aws-ids.sh` as its first command, fails the job while the name still exists as a variable, and `configure-aws-credentials` runs with `mask-aws-account-id: true`. trivy reads the login from the docker config, and `scripts/registry.py` sends it to a token realm only when the realm and the registry being read are both the host it was stored for, and reads a registry that refuses it anonymously, saying so once on stderr. These two are the only jobs granted `id-token`, each at job level. Every job that renders a pinned chart waits on it (`needs: charts`) and restores that cache, so a registry is read once per pin set; `scripts/registry.py` hands out a cached archive only while it still hashes to its record. A chart read exits 1 when the registry answered and ruled the pin out, and 2 when the registry could not be read. Each of these jobs, and each scheduled job in `chart-provenance.yml` that reads upstream through the client, sets a `timeout-minutes` above `CALL_BOUND_SECONDS` in `scripts/registry.py`: the deadline one client call runs to, its token request included, plus the one socket read a body still arriving at that deadline can have under way. `docs/runbooks/render-gate-failures.md` covers a red run
- `workflow-id-masking` runs `scripts/check-workflow-id-masking.py`, its `--self-test`, and `scripts/mask-aws-ids.sh --self-test`. The gate holds every workflow to reading an AWS account id or role ARN only as a secret, whole, masked by the mask script as the first command of the first step that receives it, never from a variable, an input, a matrix value or a literal, with `mask-aws-account-id: true` on every `configure-aws-credentials` step and a leftover-variable guard (`vars.NAME != ''`) beside every secret read. The gate, the mask script and the core that script runs (`scripts/mask-aws-ids.py`) are landing-zone's, vendored byte for byte: `scripts/vendored.json` records the repository, path, commit and SHA-256 of each, and the gate fails when the bytes stop matching, so a change lands there first and is re-vendored here with the record moved in the same commit. What is particular to this repository is its policy, `scripts/workflow-id-masking.toml`: the floor a scan must meet, the self-test's cases anchored in these workflows, and `ECR_PUBLIC_PULL_ROLE_ARN` as the one id allowed at repository level (`[repository_level_ids]`); any other id must be an environment secret with a refuse-inherited-config job, as landing-zone's are. ruff excludes the vendored Python, and `scripts/tests/test_workflow_id_masking.py` holds that exclusion to the record and runs both self-tests under the coverage run
- `gate-tests` runs the gate scripts' unit suite under coverage (`scripts/tests/run.py`), then the controls, the empty-corpus probes and the reverify harness. `scripts/tests/test_properties.py` holds four invariant carriers to properties Hypothesis searches rather than to listed cases: the digest-pin matcher, the transport-failure classifier, the label-value grammar and the burn-rate arithmetic. Every input that has broken one stays as an `@example`, so a regression fails the same way each run. Hypothesis is test-only and hash-pinned in `requirements.txt` like every other distribution. It keeps its example database and caches under `~/.cache/eks-gitops/hypothesis`, never in the tree; a CI runner starts with none, so a failure there prints the `@reproduce_failure` line that replays it
- **Id naming rule:** a secret, variable or input that carries an AWS account id or a role ARN is named with `ROLE_ARN`, `ARN`, `ACCOUNT_ID`, `ACCOUNT_NUMBER`, `AWS_ACCOUNT`, `STATE_BUCKET` or `TFSTATE` among its words. The id-masking gate recognises ids by that name and by the keys they feed, so a name outside the rule is a review-time violation, not a pass
- Chart pins in `applicationsets/`, the images the catalog's own charts pin, every Go module's requires, the CI tool downloads, the schema catalog refs in `scripts/kubeconform-scan.sh`, the grafana.com dashboard revisions under `dashboards/`, the Bottlerocket release each EC2NodeClass selects and the GitHub Actions are all watched by Renovate (`renovate.json`, extending the org preset at `nanohype/.github`). A node image has a pin per environment, production's in `addons/operations/karpenter-resources/base` and development's and staging's in their overlays, and Renovate proposes each in a pull request of its own once the release is 3, 7 and 14 days old; `check-node-images.py` fails one that puts an environment ahead of the one before it. That holds the order at each commit, not a history: Renovate picks each environment's newest eligible release on its own, so production can take a release staging went straight past. A dashboard revision is read through the `grafana-dashboards` custom datasource, and every revision bump moves in one pull request. A catalog chart's image is pinned by tag and digest in its values, and `check-renovate-coverage.py` finds it in the chart's render: a customManager must read its tag and digest where it is written, and any other pin of the same image, such as the chart's own version, must name the tag the render runs
- A scheduled workflow, `.github/workflows/chart-provenance.yml`, runs weekly (Mondays)
  and re-resolves every upstream pin against what was recorded for it. One job
  runs `scripts/check-chart-deprecation.py --live`, so a chart that is
  deprecated, moved, or no longer resolves to what it did at pin time surfaces on
  a schedule rather than at the next sync. The other runs
  `scripts/check-directory-manifest-size.py --live`, which re-measures each
  pinned directory source: the blocking half already fails when a pin moves away
  from its measurement, and what only a clone can answer is whether a tag nobody
  moved here was moved upstream underneath it. A third runs
  `scripts/check-lb-scheme-inputs.py --live`, which re-derives the inputs the AWS
  Load Balancer Controller decides a load balancer's scheme from. All three need
  the network, which is why none is on the merge path
- Manual diff rendering available via `.github/workflows/diff.yml`

## Claude Code Tooling

### Commands
- `/validate` — Run `task validate` (every gate the Taskfile's `validate` target aggregates: lint, typecheck, the renders, schema, policy and the derivation gates), diagnose failures
- `/add-addon` — Scaffold a new addon (Helm flat values or Kustomize base/overlays)
- `/add-policy` — Scaffold a new Kyverno ValidatingPolicy (base + 3 overlays + ApplicationSet entry)
- `/render` — Render manifests for an environment via `task render`
- `/diff-envs` — Compare rendered output between two environments
- `/chart-versions` — Audit Helm chart versions across all ApplicationSets, flag drift
- `/check-overlay` — Verify environment values files contain only deltas from base

### Agents
- **validator** — Runs 8 structural checks: YAML lint, kustomize build, chart version consistency, overlay delta compliance, structural completeness, ApplicationSet integrity, sync wave ordering, policy enforcement modes

### Guarded Operations
- **Allowed**: `task`, `yamllint`, `kustomize`, `helm search/repo`, `diff`, file rendering
- **Denied**: `kubectl`, `argocd`, `helm install/upgrade/uninstall/delete` — this is a config repo, no cluster mutation
- **Hooks**: YAML files are auto-linted on save; edits to `rendered/` are blocked (generated output)
