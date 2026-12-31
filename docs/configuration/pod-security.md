# Pod Security

Every namespace this catalog creates enforces a [Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/) level through Pod Security Admission, the API server's own pod-security control. Kyverno keeps the organization's own rules: labels, probes, `runAsNonRoot`, resource limits and image verification.

## The levels

Each namespace carries six labels:

| Label | Value |
| --- | --- |
| `pod-security.kubernetes.io/enforce` | the namespace's level, below |
| `pod-security.kubernetes.io/warn` | `restricted` |
| `pod-security.kubernetes.io/audit` | `restricted` |
| `pod-security.kubernetes.io/{enforce,warn,audit}-version` | `v1.36` |

The API server refuses a pod that does not meet `enforce`. For one that meets `enforce` but not `restricted`, it returns a warning to the client that submitted it, and records an audit annotation. `warn` and `audit` therefore report, on every namespace, what stands between it and the strictest level.

| Level | Namespaces | Why |
| --- | --- | --- |
| `privileged` | `falco` | Falco's DaemonSet runs privileged, with host mounts, to watch every node's syscalls. |
| | `otel-agent` | The OpenTelemetry node agent tails pod logs through host paths (`/var/log/pods`). |
| | `trivy-system` | trivy-operator's node-collector Jobs, created at runtime, mount host paths to read each node's configuration. |
| | `velero` | node-agent mounts host paths, and Velero builds every data mover pod with node-agent's volumes. |
| `baseline` | every other namespace the catalog creates | |
| `restricted` | `eval-runner` | Set by the eks-agent-platform operator chart, which ships that namespace (below). |

kube-system is EKS's own namespace, not one this catalog creates, so it stays as EKS leaves it. A tenant's namespaces come from the agent-platform operator or the portal's tenant boundary, outside this catalog.

## Where the labels are set

- **An ApplicationSet whose destination namespace is literal** sets the labels in its template's `syncPolicy.managedNamespaceMetadata`, beside `CreateNamespace=true`. An example is `applicationsets/addons-velero.yaml`.
- **An ApplicationSet whose elements name their namespaces** sets them the same way, reading the level from each element's `podSecurity`. An example is `applicationsets/addons-security.yaml`.
- **An ApplicationSet that also holds a kube-system element** sets them through a `templatePatch`, which labels only elements that carry a `podSecurity`. An example is `applicationsets/addons-bootstrap.yaml`.
- **A namespace whose Namespace object the catalog ships** has its labels set on that object, and by nothing else:
  - grafana-operator, in `dashboards/base/namespace.yaml`;
  - cilium-secrets, through Cilium's `secretsNamespaceLabels`;
  - eval-runner, by the operator chart, whose `evalRuntime.podSecurity.version` pins its version.

  ArgoCD applies every Application's objects with one field manager, `argocd-controller`, and tracks a shipped Namespace by an annotation. An Application writing the same namespace's metadata through `managedNamespaceMetadata` applies it without that annotation, under the same manager, so each such sync would strip it.

When several Applications write one namespace, they write identical labels. Under one field manager, a label one of them leaves out is removed when it syncs and restored when another does.

## The version

The `-version` labels pin `v1.36`, the Kubernetes minor landing-zone's clusters run. A cluster upgrade therefore does not change what is enforced until this repository moves the pin. To move it:

1. Move `k8s.io/pod-security-admission` in `scripts/podsecurity/go.mod` to at least the new minor. The gate refuses a pin newer than the checks it runs.
2. Change every `-version` label in one commit, and with them `evalRuntime.podSecurity.version` in `addons/ai-platform/operator/values.yaml`, which the operator chart writes onto eval-runner's.

A namespace whose labels this catalog cannot pin goes in the gate's `FLOATING_VERSION`, with the reason. None is there.

## The gate

`task validate:pod-security` runs `scripts/check-pod-security.py`. CI runs it in the `pod-security` job. The gate checks five things:

1. **Labels.** It renders every ApplicationSet element's namespace metadata as the ApplicationSet controller does, through the Go program in `scripts/podsecurity`. It then holds every source of a namespace's labels to the rules above.
2. **Coverage.** Every namespace the fleet lands a pod-bearing workload in enforces a level, kube-system excepted. A kind is pod-bearing when the API server's PodSecurity admission plugin reads a pod template from it. The Go program's `kinds` command asks the plugin's own extractor which kinds those are, so a library version that reads another kind moves the gate with it.
3. **Admission.** It renders the fleet in every environment through the policy-admission gate's renderer. Every workload's pod template, as the plugin's extractor reads it, is evaluated at its namespace's level by `k8s.io/pod-security-admission`, the API server's own checks.
4. **Runtime pods.** Controllers create some pods at runtime, and no render shows them. These are trivy's node collector, Velero's data movers and Argo Workflows' step pods. Each is listed in `RUNTIME_PODS` with the level it needs and why. The gate fails when a namespace's level drops below what its runtime pods need. Envoy Gateway's proxies and cert-manager's ACME solvers run nowhere the catalog labels, and the gate checks that the catalog still renders no Gateway and no HTTP-01 issuer.
5. **Kustomize roots.** A kustomize root that renders pods or a Namespace must be one the fleet render includes.

## Adding an addon

Give the namespace its level where the namespace is set:
- a `podSecurity` on the element, or a literal level in a single-namespace ApplicationSet's template;
- no `podSecurity` for an element in kube-system.

Choose `baseline` unless the addon's pods need host access. The gate shows which pods fail which level, worded as the API server words a refusal.

## Rollout

The labels reach an existing namespace at its Applications' next sync. Every Application here syncs with `ServerSideApply=true`, so labels set by others are kept. Enforcement applies to pods created after a label lands, and running pods are not evicted.
