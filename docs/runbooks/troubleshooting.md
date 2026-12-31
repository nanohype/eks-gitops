# Troubleshooting

## Kustomize Build Failures

```bash
# Build Kustomize overlays for a specific environment
task kustomize:build:env ENVIRONMENT=development
```

**Common issues:**

- **Invalid YAML** — run `yamllint -c .yamllint.yaml <file>` first
- **Missing base reference** — Kustomize overlays must reference `../../base` correctly
- **Missing values files** — Helm addons need `values.yaml` plus a `values-{env}.yaml`
  for every environment their ApplicationSet selector reaches: the three spoke
  environments always, and `hub` where the appset does not exclude it. Run
  `task validate:env-coverage` to see which pairs disagree.
- **Kustomize addon path** — ensure `overlays/<env>/kustomization.yaml` exists for Kustomize addons

## ApplicationSet Not Generating Applications

1. Verify the cluster secret exists and has the correct labels:
   ```bash
   kubectl get secrets -n argocd -l argocd.argoproj.io/secret-type=cluster
   kubectl get secret <name> -n argocd -o jsonpath='{.metadata.labels.environment}'
   ```

2. Check ApplicationSet controller logs:
   ```bash
   kubectl logs -n argocd -l app.kubernetes.io/component=applicationset-controller
   ```

3. Verify the `environment` label is set on the cluster secret — this is required for values file and overlay path resolution

## Helm Values Not Applying

1. Verify the ApplicationSet element has the correct `path` pointing to the addon directory

2. Ensure both values files exist in the addon directory:
   - `values.yaml` (base)
   - `values-<environment>.yaml` (environment delta)

3. Verify environment delta values files only contain overrides (not full base copy)

4. Check Helm chart version supports the values being set — some keys change between versions

5. Check ArgoCD Application sources — the `$values` ref must resolve to the correct Git repository and branch

## Sync Stuck or Failing

1. Check ArgoCD application status:
   ```bash
   argocd app get <app-name>
   argocd app sync <app-name> --dry-run
   ```

2. Review sync errors in the ArgoCD UI

3. Check if CRDs are missing — CRD-dependent resources fail if the CRD chart hasn't synced yet. Verify sync waves are ordered correctly.

4. Verify RBAC permissions for the ArgoCD service account

5. For StatefulSet volume issues, check the `ignoreDifferences` section in the observability ApplicationSet

## Kyverno Policy Issues

1. Check policy status:
   ```bash
   kubectl get validatingpolicy,mutatingpolicy,imagevalidatingpolicy
   kubectl describe validatingpolicy <name>
   kubectl describe mutatingpolicy inject-adopt-lb-subnets
   kubectl describe imagevalidatingpolicy verify-images
   ```

2. View policy reports:
   ```bash
   kubectl get policyreport -A
   kubectl get clusterpolicyreport
   ```

3. In development, policies are in Audit mode (`validationActions: [Audit]`) — violations generate reports but don't block. The networking and identity groups' ValidatingPolicies are the exceptions: they hold an agent-platform tenant's boundary, its network, the identities its namespace acts with and the labels that say whose the namespace is, and deny in every environment, development included (`scripts/check-policy-admission.py:"BOUNDARY_GROUPS = ["networking", "identity"]"`). In staging/production, the ValidatingPolicies and `verify-images` carry `validationActions: [Deny]` — violations are rejected. In staging/production an UPDATE to an object that already violated a ValidatingPolicy is still admitted, and its admission report records the request as a pass (the legacy engine recorded a skip); only a CREATE, or an UPDATE that introduces the violation, is refused. Development judges every request on the new object alone, so an UPDATE to a violating object reports as a fail, as before. The pod-level policies match neither a ReplicationController, for which Kyverno 1.20's autogen has no variant, nor a ReplicaSet, which they leave out so that a Deployment older than Deny can still roll out: a non-compliant one is admitted, and its pods are refused with `FailedCreate` events on it.

4. Kyverno 1.20 no longer executes the legacy `kyverno.io` kinds (`ClusterPolicy`, `Policy`, `CleanupPolicy`, `ClusterCleanupPolicy`, `PolicyException`) and refuses to create or update them. If `kubectl get clusterpolicies,policies.kyverno.io,cleanuppolicies,clustercleanuppolicies,policyexceptions.kyverno.io -A` returns anything, the `kyverno` chart's pre-upgrade hook (`kyverno-check-legacy-policies`) fails, and ArgoCD reports the `kyverno` Application's PreSync hook as failed. Delete the objects ArgoCD does not own (they can still be read, exported and deleted), then sync `kyverno` again. Do not set `upgrade.acknowledgeLegacyPoliciesNotEnforced` or turn `upgrade.legacyPolicyCheck` off: either would let the upgrade through with those objects silently unenforced.

5. A `ghcr.io/nanohype/*` pod denied by `verify-images` with "image is not signed by a nanohype release workflow" or "carries no SPDX SBOM attestation" was not signed and attested by a `release.yml`/`release.yaml` workflow on a tag push. Inspect the signer with `cosign tree <image>` and `cosign verify <image> --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity-regexp '.*'`. That `--certificate-identity-regexp '.*'` accepts a signature from any workflow, so its output names who signed and proves nothing about whether the policy would admit the image; never carry it into a verification step. An admitted pod's image carries `@sha256:` — admission pins the tag to the digest it verified.

6. `verify-images` matches Pods, never their controllers, so a Deployment, StatefulSet, DaemonSet or Job naming an image that fails verification is admitted and its pods are refused. The denial shows up as `FailedCreate` events on the ReplicaSet or Job (`kubectl get events -n <namespace> --field-selector reason=FailedCreate`), and the controller's pod template keeps the tag git holds.

7. In a tenant namespace, `restrict-tenant-network-policies` refuses a NetworkPolicy that declares egress ("a NetworkPolicy in a tenant namespace may declare ingress alone"), any write or delete of a `cilium.io` object ("only the eks-agent-platform operator writes or deletes <kind> in a tenant namespace, Cilium its own"), and a change to or delete of a network object the operator labels as its own ("<kind> <name> is the eks-agent-platform operator's"), from anyone but the operator. Cilium's agent and operator writing their own kinds never reach Kyverno, and the namespace controller deletes anything with its namespace. The garbage collector is refused a tenant pod's CiliumEndpoint and retries; Cilium deletes it as the pod goes, or its operator collects it within five minutes, so a garbage-collector error naming the policy is the policy working. A tenant chart's ingress-only NetworkPolicy is admitted, and so is its delete. A refusal of a tenant's GitOps, through Argo CD's application controller, or of a tenant's own workload is the policy working; a tenant that needs more egress asks for it through its Platform. If the refused writer is the operator itself (Platform reconciles failing on their policies), a tenant namespace stays `Terminating` (the namespace controller refused), or tenant pods' CiliumEndpoints do not appear (Cilium refused), a chart or Kubernetes release renamed a ServiceAccount: move the username in `policies/kyverno/networking/base/restrict-tenant-network-policies.yaml` with the release.

8. An ExternalSecret in an agent-platform tenant's namespace that names the `aws-secrets-manager` ClusterSecretStore is refused by External Secrets: the store's conditions admit every namespace but a tenant's. That is the store working. A tenant reads its own secrets through its own role, scoped to its own prefix in Secrets Manager.

9. In a tenant namespace, `restrict-tenant-external-secrets` refuses a create or update of any External Secrets kind, an ExternalSecret, SecretStore, PushSecret or generator, from any identity ("nothing writes a <kind> in a tenant namespace"). Each would reach Secrets Manager with the External Secrets controller's role, which can read another tenant's secrets, so a refusal of a tenant's GitOps, its workload or the operator is the policy working: a tenant reads its secrets through its own role. A tenant's Application is refused sooner: its Platform's Argo CD project permits none of these kinds and no `cilium.io` one, so one such object in its source fails the whole sync ("is not permitted in project <platform>"), and nothing else in it is applied until the object leaves the source. On the `vcluster` isolation tier the same message names a cluster-scoped kind until Argo CD's sync impersonation is on and every Application in the project names the Platform's own vcluster; the Platform's `ClusterScopedKindsAdmitted` condition says which is missing. The controller's own updates are skipped before Kyverno is called. If a tenant namespace stays `Terminating` on an External Secrets object's finalizer, the external-secrets chart renamed its ServiceAccount: move the username in `policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml` with the release.

10. In a tenant namespace, `restrict-gateway-proxy-labels` refuses a Deployment, ReplicaSet or Pod carrying Envoy Gateway's three proxy labels, on itself or in its pod template ("carrying the Envoy Gateway proxy labels, on itself or its pods, comes only from"), unless Envoy Gateway, the deployment controller or the ReplicaSet controller writes it, in that order down the chain. It refuses a Binding carrying any one of the three, and a status write that completes them on a Pod or ReplicaSet, whoever makes it ("adds an Envoy Gateway proxy label"); one that leaves the three as they were is skipped before Kyverno is called. Envoy AI Gateway's controller annotating a proxy Pod or the proxy Deployment's pod template is skipped before Kyverno is called, while the three labels stay as they were. A tenant workload refused this way copied the proxy's labels; dropping any one of them admits it. If a tenant's extproc config changes stop rolling out, with "failed to patch pod" or "failed to patch deployment" in Envoy AI Gateway's controller log naming this policy, the ai-gateway-helm chart renamed its ServiceAccount or the catalog moved its namespace: correct the username in the policy's `not-ai-gateways-annotation` condition. If a tenant's gateway stops scaling with `FailedCreate` events on its proxy ReplicaSet naming this policy, the controller manager is writing as an identity other than `system:serviceaccount:kube-system:replicaset-controller`, or Envoy Gateway's ServiceAccount moved: correct the username in `policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml`. If a proxy Deployment, ReplicaSet or Pod stays `Terminating` holding the `foregroundDeletion` or `orphan` finalizer, a foreground or orphaning delete reached it, and the policy refuses the garbage collector's update that removes the finalizer (`system:serviceaccount:kube-system:generic-garbage-collector may not write one`). Removing the finalizer by hand is refused the same way. Delete the object again in the background, the Deployment before its ReplicaSet (`kubectl delete deployment <name> -n <namespace> --cascade=background`): the API server then takes the finalizer off as part of the delete, which this policy does not match. The platform's own deletes run in the background and leave no such finalizer. The policy reads no object written before it landed: `kubectl get deployments,replicasets,pods -A -o json | jq -r '.items[] | select(.metadata.namespace | startswith("tenants-")) | select(any(.metadata.labels, .spec.template.metadata.labels; .["app.kubernetes.io/name"] == "envoy" and .["app.kubernetes.io/component"] == "proxy" and .["app.kubernetes.io/managed-by"] == "envoy-gateway")) | .metadata.namespace + "/" + .kind + "/" + .metadata.name + " " + (.metadata.ownerReferences // [] | map(.kind + "/" + .name) | join(","))'` lists each one carrying the three with what owns it. A Gateway owns a proxy's Deployment, that Deployment its ReplicaSets and a ReplicaSet its Pods; any other should be deleted, starting with what makes the Pods.

11. Items 9, 10, 12, 13, 14, 15 and 16's policies fail closed, and each matches more than it refuses: `restrict-tenant-external-secrets` and `restrict-tenant-kyverno-policies` every namespaced kind in a tenant namespace, `restrict-gateway-proxy-labels` every Deployment, ReplicaSet and Pod there, the status writes of the last two and every Binding, `restrict-tenant-token-secrets` every Secret, `restrict-tenant-pod-service-accounts` every Pod, every ephemeral container added to one and every workload that makes them, `restrict-tenant-role-bindings` every RoleBinding, and `restrict-tenant-namespace-labels` every update of the namespace itself, its status and finalize writes among them. Match conditions narrow each to what it refuses. Kyverno registers a policy's conditions on a webhook of the policy's own only when every one compiles where the API server evaluates it, and otherwise places the policy in a shared webhook, `vpol.validate.kyverno.svc-fail` with the first eight characters of a digest of its selectors appended when policies carry different ones, as this catalog's do. There, while Kyverno cannot answer, every write those rules match in a tenant namespace, and every update of the namespace itself, is refused, the tenant's own workloads included, not only what they refuse. Kyverno 1.20 registers every one of them on a webhook of its own against a Kubernetes 1.36 API server; no EKS cluster has yet shown it. On a live one, `kubectl get validatingwebhookconfiguration kyverno-resource-validating-webhook-cfg -o yaml` should list `vpol.validate.kyverno.svc-fail-finegrained-restrict-tenant-external-secrets`, `vpol.validate.kyverno.svc-fail-finegrained-restrict-gateway-proxy-labels`, `vpol.validate.kyverno.svc-fail-finegrained-restrict-tenant-token-secrets`, `vpol.validate.kyverno.svc-fail-finegrained-restrict-tenant-pod-service-accounts`, `vpol.validate.kyverno.svc-fail-finegrained-restrict-tenant-role-bindings`, `vpol.validate.kyverno.svc-fail-finegrained-restrict-tenant-kyverno-policies` and `vpol.validate.kyverno.svc-fail-finegrained-restrict-tenant-namespace-labels`, each carrying its policy's `matchConditions`. If any of them is served by one of the shared `vpol.validate.kyverno.svc-fail-…` webhooks instead, Kyverno's logs at verbosity 6 name the condition it could not compile.

12. In a tenant namespace, `restrict-tenant-token-secrets` refuses a create or update of a Secret of type `kubernetes.io/service-account-token` ("only Kubernetes' own controllers write a Secret of type kubernetes.io/service-account-token in a tenant namespace") from any identity but Kubernetes' own: the token controller filling a token, which writes as the controller manager itself, the API server recording when a token last authenticated, and the legacy token cleaner. Those are skipped before Kyverno is called. Every pod mounts a short-lived token for its own ServiceAccount, so a refusal of a tenant's GitOps, its workload or the operator is the policy working. On the vcluster tier, a token Secret written inside the vcluster reaches the host as an Opaque one, which the policy leaves alone. A token Secret written before the policy landed is not read again, and its token keeps working until the Secret is deleted: `kubectl get secrets -A --field-selector type=kubernetes.io/service-account-token` lists every one, and one in a `tenants-*` namespace should go. If the API server's `kubernetes.io/legacy-token-last-used` label stops moving on such a Secret, or the cleaner's `kubernetes.io/legacy-token-invalid-since` never appears, with this policy named in the control plane's logs, a Kubernetes release moved the identity it writes as: correct the username in `policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml`.

13. In a tenant namespace, `restrict-tenant-pod-service-accounts` refuses a create or update of a Pod, or of a Deployment, ReplicaSet, StatefulSet, DaemonSet, Job, CronJob or ReplicationController by its pod template, that names any ServiceAccount but `tenant-runtime` ("pods in a tenant namespace run as tenant-runtime"), the namespace's `default` included, unless the eks-agent-platform operator, Envoy Gateway for its proxy's Deployment, the Kubernetes controller that makes that kind from a template, the vcluster syncer for a Pod in its own namespace, or the vcluster Application for its control plane's StatefulSet in its own namespace writes it. An ephemeral container added to a pod under another account is refused to everyone but the syncer, an administrator's `kubectl debug` included. Those writes are skipped before Kyverno is called, and so is Envoy AI Gateway's controller annotating a proxy Pod or the proxy Deployment's pod template while what the pods run stays as it was. A tenant workload refused this way names another account or none: it sets `serviceAccountName: tenant-runtime`. A KEDA ScaledJob naming another account is admitted and its Jobs are refused, with the refusal in the KEDA operator's log and the ScaledJob's events. A vcluster-tier Platform's control plane is refused ("StatefulSet vcluster names vc-vcluster") while its Application syncs as Argo CD's application controller. It is admitted from `argocd-vcluster-sync`, the identity eks-agent-platform's operator gives that Application and Argo CD syncs as once sync impersonation is on, so a vcluster cannot be installed or upgraded until landing-zone turns impersonation on. If the refusal names `argocd-vcluster-sync` itself, the vcluster chart writes its control plane as something other than a StatefulSet under `vc-vcluster`: read what the release writes before widening the policy's `not-a-writer-adr-0003-excepts` condition. If a workload's pods stop appearing, with `FailedCreate` events naming this policy, the controller manager writes as an identity other than the controller's own ServiceAccount; if a tenant's gateway stops scaling with Envoy Gateway's reconcile failing on it, Envoy Gateway's ServiceAccount moved: correct the username in `policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml`. If a tenant's extproc config changes stop rolling out, with "failed to patch pod" or "failed to patch deployment" in Envoy AI Gateway's controller log naming this policy, the ai-gateway-helm chart renamed its ServiceAccount, the catalog moved its namespace, or the controller began changing the pod spec it annotates: correct the username in the policy's `not-ai-gateways-annotation` condition, or read what the new release writes before widening it. A pod or workload under another account that stays `Terminating` holding the `foregroundDeletion` or `orphan` finalizer is item 10's case: the policy refuses the garbage collector's update.

    The policy reads nothing written before it landed: `kubectl get deployments,replicasets,statefulsets,daemonsets,jobs,cronjobs,replicationcontrollers,pods -A -o json | jq -r '.items[] | select(.metadata.namespace | startswith("tenants-")) | ((.spec.jobTemplate // .).spec.template.spec // .spec).serviceAccountName as $account | select($account != "tenant-runtime") | .metadata.namespace + "/" + .kind + "/" + .metadata.name + " " + ($account // "default")'` lists each one under another account, and one that none of the writers above made should be deleted.

14. In a tenant namespace, `restrict-tenant-role-bindings` refuses a create or update of a RoleBinding naming a User, a Group other than the namespace's own `system:serviceaccounts:<namespace>`, or a ServiceAccount of another namespace ("a RoleBinding in a tenant namespace names that namespace's ServiceAccounts alone"), whoever writes it; the message names each subject that reaches outside. A binding of the namespace's own accounts, or of its own group, is skipped before Kyverno is called, the operator's `argocd-sync` binding among them. A tenant chart refused this way grants a subject outside its namespace: bind the namespace's own ServiceAccount instead. The policy does not read a binding written before it landed: `kubectl get rolebindings -A -o json | jq -r '.items[] | select(.metadata.namespace | startswith("tenants-")) | select(any(.subjects[]?; .kind == "User" or (.kind == "Group" and .name != "system:serviceaccounts:" + .namespace) or (.kind == "ServiceAccount" and (.namespace // "") != "" and .namespace != .metadata.namespace))) | .metadata.namespace + "/" + .metadata.name'` lists each one that reaches outside, and each should be deleted or rewritten.

15. In a tenant namespace, `restrict-tenant-kyverno-policies` refuses a create of a Kyverno policy or PolicyException, and an update that changes one, whoever makes it ("nothing writes a <kind> in a tenant namespace"). A policy there would apply to every write in the namespace, the platform's included, so a refusal of a tenant's GitOps, its workload or the operator is the policy working: a rule a tenant's workloads need goes in this catalog. The reports Kyverno's own controllers write are left alone. An update that leaves the spec, labels and annotations as they were is skipped before Kyverno is called, so a delete of one already there finishes, a foreground one included. The policy does not read one written before it landed, and a policy there keeps acting until it is deleted: `kubectl get namespacedvalidatingpolicies.policies.kyverno.io,namespacedmutatingpolicies.policies.kyverno.io,namespacedgeneratingpolicies.policies.kyverno.io,namespaceddeletingpolicies.policies.kyverno.io,namespacedimagevalidatingpolicies.policies.kyverno.io,policyexceptions.policies.kyverno.io -A` lists every one, and one in a `tenants-*` namespace should go. A NamespacedGeneratingPolicy that synchronizes takes what it generated with it, unless it sets `spec.evaluation.orphanDownstreamOnPolicyDelete.enabled`.

16. On a tenant's namespace, `restrict-tenant-namespace-labels` refuses an update that adds, changes or removes a label the eks-agent-platform operator puts there, from anyone but the operator ("only the eks-agent-platform operator changes the labels of a tenant namespace"): `app.kubernetes.io/managed-by`, `app.kubernetes.io/component` and `app.kubernetes.io/part-of`; `agents.nanohype.dev/platform`, `agents.nanohype.dev/tenant` and `agents.nanohype.dev/persona`; `platform.nanohype.dev/team` and `platform.nanohype.dev/environment`; and `pod-security.kubernetes.io/enforce`, `pod-security.kubernetes.io/audit` and `pod-security.kubernetes.io/warn`. The tenant, the team and the persona come from the Platform the namespace belongs to: change one there, and the operator writes the label. The environment is the cluster's, and the rest do not change. The three `pod-security.kubernetes.io/*-version` labels, which the operator leaves unset, are held with them: setting or changing one is refused, and anyone may take one off. Every other label and every annotation is left alone. An update that leaves all of these as they were is skipped before Kyverno is called, once the policy is on a webhook of its own (item 11): Argo CD's own label and tracking annotation, a team's label, and what Kubernetes' controllers write while the namespace is deleted. Creating or deleting a namespace never reaches the policy.

    A namespace is a tenant's here when it carries `app.kubernetes.io/managed-by: eks-agent-platform` and `app.kubernetes.io/component: tenant`, whether or not a Platform has it: one given both by mistake is deleted and created again without them. The policy holds a tenant's namespace from the moment Kyverno registers it, and rewrites nothing already there. The operator re-reads each Platform about once a minute, and puts back any of its own labels that differ. It leaves a version label where it is: `kubectl get namespaces -l app.kubernetes.io/managed-by=eks-agent-platform,app.kubernetes.io/component=tenant -o json | jq -r '.items[] | select(any(.metadata.labels | keys[]; test("^pod-security[.]kubernetes[.]io/.*-version$"))) | .metadata.name'` lists each tenant's namespace carrying one. If the refused writer is the operator itself, a Platform's reconcile failing on its Namespace, the operator's chart renamed its ServiceAccount or the catalog moved its namespace: correct the username in `policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml`.

## Velero Backup Issues

1. Verify Velero is running:
   ```bash
   kubectl get pods -n velero
   velero backup get
   ```

2. Check backup storage location:
   ```bash
   velero backup-location get
   ```

3. In development, backups are disabled — no backup storage location is configured. Ensure you're checking the correct environment.

## Karpenter Launches No Nodes

Pods stay `Pending` and Karpenter creates no NodeClaim, or creates one that never
launches.

1. Read the EC2NodeClass's status. `AMIsReady` false means Karpenter could not
   resolve the image its alias names:
   ```bash
   kubectl get ec2nodeclass
   kubectl describe ec2nodeclass default
   ```

2. Each class boots a pinned Bottlerocket release, `bottlerocket@vX.Y.Z` (production's
   in `addons/operations/karpenter-resources/base/`, development's and staging's in
   their overlays). Karpenter resolves it through the SSM parameter
   `/aws/service/bottlerocket/aws-k8s-<minor>/<arch>/<release>/image_id`, so the
   release must ship a variant for the cluster's Kubernetes minor. After an EKS minor
   upgrade, a release older than that minor's first Bottlerocket variant resolves
   nothing. Bottlerocket's `CHANGELOG.md` names the release that added each
   `aws-k8s-<minor>` variant.

3. Move the pins to a release that ships the variant, in promotion order:
   development, then staging, then production. `task validate:node-images` fails a
   change that puts an environment ahead of the one before it. Do this before the
   upgrade, not after: until the pin moves, no node launches in that cluster.

## Falco Issues

1. Check Falco pods for OOMKills (known memory leak in modern-bpf driver):
   ```bash
   kubectl get pods -n falco
   kubectl describe pod -n falco -l app.kubernetes.io/name=falco
   ```

2. If pods are OOMKilled, verify memory limits are set high enough (2Gi+ recommended)

3. Check Falco logs for driver initialization:
   ```bash
   kubectl logs -n falco -l app.kubernetes.io/name=falco --tail=50
   ```

4. For persistent OOM issues, consider scheduling daily rolling restarts of the DaemonSet until the upstream fix ships
