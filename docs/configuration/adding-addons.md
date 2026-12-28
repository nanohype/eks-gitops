# Adding a New Addon

Step-by-step guide for adding a new addon to the platform.

## Helm Addon (default)

Most addons use Helm charts managed via ArgoCD multi-source.

### 1. Create the Directory

```bash
mkdir -p addons/<category>/<addon-name>
```

Categories: `bootstrap`, `networking`, `security`, `observability`, `operations`, `ai-platform`, `argo-platform`

### 2. Create Base Values

**`values.yaml`:** Add the complete base values shared across all environments.

```yaml
# <Addon name> - base configuration

resources:
  requests:
    cpu: 100m
    memory: 256Mi
  limits:
    cpu: 500m
    memory: 512Mi

tolerations:
  - key: CriticalAddonsOnly
    operator: Exists
```

### 3. Create Environment Values

For each environment, create a delta-only values file. Only include values that differ from base:

A fourth environment, `hub`, exists for the fleet-management cluster. Whether an addon needs `values-hub.yaml` follows from its ApplicationSet's cluster selector, not from a rule of thumb: most appsets exclude the hub with `environment NotIn [hub]`, and the ones that do not — bootstrap and otel-agent — reach it. `scripts/check-env-coverage.py` compares each appset's reach against the values files present and fails when an addon is selected for an environment it cannot render for.


**`values-development.yaml`:**
```yaml
# <Addon name> - Development overrides
# Uses base configuration — no environment overrides
```

**`values-staging.yaml`** and **`values-production.yaml`:** Same pattern — only include overrides.

### 4. Add to ApplicationSet

Edit the appropriate Helm ApplicationSet in `applicationsets/` (e.g., `addons-security.yaml`, `addons-operations-helm.yaml`):

```yaml
- list:
    elements:
      # ... existing entries ...
      - appName: <addon-name>
        namespace: <target-namespace>
        podSecurity: baseline
        chartRepo: <helm-repo-url>
        chart: <chart-name>
        chartVersion: <version>
        path: addons/<category>/<addon-name>
        syncWave: "<wave-number>"
```

Choose a sync wave appropriate for the addon's category (see [Architecture Overview](../architecture/overview.md)). A wave orders when the addon's Application is created, not when the Applications before it finish syncing. So if the addon renders a kind whose CRD another addon installs, record the edge in `CRD_PRECEDENCE` in `scripts/check-sync-waves.py`, and give its ApplicationSet `SkipDryRunOnMissingResource=true` in `syncOptions` and the consumer retry (`limit: -1`, 5s doubling to a 3m cap, with `refresh: true`). `task validate:sync-waves` fails until both are there, and fails when the record names an edge the renders do not show. It also fails when the addon renders a kind that is not built into Kubernetes and whose CRD no addon installs: install that CRD through an Application first.

`podSecurity` is the Pod Security level the namespace enforces: `baseline` unless the addon's pods need host access, and nothing for an element in kube-system. An ApplicationSet with a literal destination namespace sets the level in its template instead. See [Pod Security](pod-security.md). `task validate:pod-security` evaluates the addon's pods at that level, and names each check a pod fails.

---

## Kustomize Addon

For addons that deploy raw Kubernetes resources without Helm.

### 1. Create the Directory Structure

```bash
mkdir -p addons/<category>/<addon-name>/base
mkdir -p addons/<category>/<addon-name>/overlays/{development,staging,production}
# plus overlays/hub if the addon's ApplicationSet selector reaches the hub
```

### 2. Create Base Resources

**`base/kustomization.yaml`:**
```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization

resources:
  - <resource>.yaml
```

**`base/<resource>.yaml`:** The Kubernetes resource manifests.

### 3. Create Overlays

**`overlays/<env>/kustomization.yaml`:**
```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization

resources:
  - ../../base
```

Add patches in overlays as needed for environment-specific configuration.

### 4. Add to ApplicationSet

Edit the appropriate Kustomize ApplicationSet (e.g., `addons-bootstrap-kustomize.yaml`, `addons-operations-kustomize.yaml`):

```yaml
- list:
    elements:
      # ... existing entries ...
      - appName: <addon-name>
        namespace: <target-namespace>
        podSecurity: baseline
        path: addons/<category>/<addon-name>
        syncWave: "<wave-number>"
```

As for a Helm addon, `podSecurity` is its namespace's Pod Security level ([Pod Security](pod-security.md)). Both ApplicationSets named above hold only kube-system elements today, so neither writes labels yet. The first element outside kube-system also needs the `templatePatch` that `applicationsets/addons-bootstrap.yaml` carries, and `task validate:pod-security` fails until it has one.

---

## Document It

Name the addon's Application, as its `appName` gives it, in the wave tables of `README.md` and [Architecture Overview](../architecture/overview.md), at its wave, and its directory in the README's directory tree and in its category's line in `AGENTS.md`. `task validate:sync-waves` fails a table that leaves an Application out or gives it another wave, and `task docs` fails a tree or a list that names a category's addons and leaves one out.

## Validate

```bash
# Lint
task lint:yaml

# Build all environments
task kustomize:build

# Every namespace a level, every pod admitted at it
task validate:pod-security

# The wave tables, the README's directory tree and AGENTS.md's list name the addon
task validate:sync-waves
task docs

# Render to inspect output
task render ENVIRONMENT=development
```

## Commit and PR

Follow the branch naming convention: `feat/add-<addon-name>`
