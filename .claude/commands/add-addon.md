Scaffold a new addon with all required files.

Gather the following from the user (or from $ARGUMENTS if provided):
1. **Category**: one of bootstrap, networking, security, observability, operations, ai-platform, argo-platform
2. **Addon name**: kebab-case (e.g., `metrics-server`)
3. **Type**: Helm (default) or Kustomize
4. **Namespace**: Kubernetes namespace for the addon
5. **Sync wave**: the ArgoCD sync wave number (bootstrap: -1 to 2, networking: 1, karpenter: 5, security: 10-12, argo-workflows-crds: 13, policies: 20-23, observability: 29-34, gateway-crds: 30, operations: 40-44, ai-platform: 21-44, argo-platform: 50-52, apps: 50-60, tenants: 100). These bands are asserted by `scripts/check-sync-waves.py` (`BANDS`) — that table is the source of truth, and the script holds this list to it.

**For Helm addons, also gather:**
6. **Helm chart name**: the chart name in the repository
7. **Helm repo URL**: the Helm repository URL
8. **Chart version**: the specific version to pin

---

## Helm Addon (default)

Create these 4 files:

### `addons/<category>/<name>/values.yaml`
```yaml
# <Addon name> - base configuration
```
(Populate with sensible defaults if the user provides them, otherwise leave as a placeholder comment.)

### `addons/<category>/<name>/values-development.yaml`
```yaml
# <Addon name> - Development overrides
# Uses base configuration — no environment overrides
```

### `addons/<category>/<name>/values-staging.yaml`
```yaml
# <Addon name> - Staging overrides
# Uses base configuration — no environment overrides
```

### `addons/<category>/<name>/values-production.yaml`
```yaml
# <Addon name> - Production overrides
# Uses base configuration — no environment overrides
```

### ApplicationSet entry
Add the addon to the appropriate ApplicationSet in `applicationsets/addons-<category>.yaml` (or `addons-<category>-helm.yaml` for operations) under `spec.generators[0].matrix.generators[1].list.elements`:
```yaml
- appName: <addon-name>
  namespace: <namespace>
  podSecurity: baseline
  chartRepo: <repo-url>
  chart: <chart-name>
  chartVersion: <version>
  path: addons/<category>/<addon-name>
  syncWave: "<wave>"
```

`podSecurity` is the namespace's Pod Security level: `baseline` unless the addon's pods need host access, and none for kube-system. See `docs/configuration/pod-security.md`.

---

## Kustomize Addon

Create these 4+ files:

### `addons/<category>/<name>/base/kustomization.yaml`
```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization

resources:
  - <resource>.yaml
```

### `addons/<category>/<name>/base/<resource>.yaml`
Create the Kubernetes resource manifests.

### `addons/<category>/<name>/overlays/<env>/kustomization.yaml`
For development, staging and production always, plus `hub` when the addon's
ApplicationSet selector reaches the hub (it does not carry `environment NotIn [hub]`).
```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization

resources:
  - ../../base
```

### ApplicationSet entry
Add the addon to the appropriate Kustomize ApplicationSet (e.g., `addons-bootstrap-kustomize.yaml` or `addons-operations-kustomize.yaml`):
```yaml
- appName: <addon-name>
  namespace: <namespace>
  podSecurity: baseline
  path: addons/<category>/<addon-name>
  syncWave: "<wave>"
```

Both ApplicationSets named above hold only kube-system elements today, so neither writes Pod Security labels yet. The first element elsewhere also needs the `templatePatch` that `applicationsets/addons-bootstrap.yaml` carries.

### Docs
Name the addon's Application (its `appName`) in the wave tables of `README.md` and `docs/architecture/overview.md`, at its wave, with the wave in parentheses where the row spans several, and add its directory to the README's directory tree and to its category's line in `AGENTS.md`. `task validate:sync-waves` and `task docs` fail until all three are there.

---

After creating all files, run `task validate` to confirm everything builds correctly.
