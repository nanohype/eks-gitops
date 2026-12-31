# Threat Model

STRIDE analysis of the eks-gitops **catalog**, organized by trust boundary. This
repo is not a running system — it is the GitOps source of truth (Helm values,
kustomize overlays, ArgoCD ApplicationSets, Kyverno policies) that a customer
**forks** and points a hub cluster at. Every mitigation below is a control that
lives **in this repo**, cited to the component that implements it, with the
residual risk a fork should weigh. A citation quotes the text it points at,
`<file>:"<text>"`, and `task docs` fails the moment that file stops holding the
text exactly once, so a citation cannot go on naming content that has moved or
gone.

The substrate this catalog deploys onto — the EKS control plane, node security,
Terraform state, per-tenant IAM — is modeled separately in the
[landing-zone threat model](https://github.com/nanohype/landing-zone/blob/main/docs/threat-model.md). Where this
model says "owned by landing-zone" it means exactly that boundary.

## Trust boundaries

```
customer fork ──ArgoCD app-of-apps──► ApplicationSets ──► fleet of clusters
      │                                     │
      │  repoURL from cluster-Secret        ├─► Kyverno admission (sign/PSS/best-practice)
      │  annotation (not hardcoded)         ├─► workload images ──Cosign keyless──► ghcr.io/nanohype/*
      │                                     ├─► ExternalSecrets ──Pod Identity──► AWS Secrets Manager
   CI gate                                  ├─► agent platform (budget/model/kill-switch CRs)
 (render→kubeconform→trivy,                 └─► per-tenant namespaces (druid, agents)
  fork-safety, sign-identity)
```

## 1. Fork / catalog integrity  (`scripts/check-hardcoded-org.py`, `applicationsets/`)

- **Tampering / Denial of the fork's own config** — a hardcoded catalog `repoURL`
  strands a fork: the customer's clusters keep syncing from `nanohype/eks-gitops`
  upstream and the fork's edits silently never take effect. Mitigated: every
  applied ApplicationSet resolves its source from
  `{{ index .metadata.annotations "gitops/repo-url" }}` off the ArgoCD cluster
  Secret (e.g. addons-observability.yaml and siblings), and
  `scripts/check-hardcoded-org.py:"CATALOG_REPO_URL = re.compile("` matches any
  `repoURL:` pointing at the catalog repo, exiting non-zero under `--blocking`
  (`scripts/check-hardcoded-org.py:"if args.blocking: return 1"`) — wired as the CI
  **fork-safety** job
  (`.github/workflows/ci.yml:"run: ./scripts/check-hardcoded-org.py --blocking"`).
  Expected count: 0.
- **Residual** — the gate is deliberately catalog-only and non-recursive: it does
  not touch `applicationsets/opt-in/` (never applied by app-of-apps) or published
  artifacts (`ghcr.io/nanohype/*`, the eks-agent-platform product repo), which a
  fork *consumes* rather than forks. A fork enabling an opt-in ApplicationSet must
  repoint its org-specific URLs by hand (documented in opt-in/README.md).

## 2. GitOps sync / app-of-apps  (`.github/workflows/ci.yml`, ApplicationSet syncPolicy)

- **Tampering** — a merged manifest deploys fleet-wide with no further review.
  Mitigated at PR time by a render→validate→scan gate: kustomize/helm render every
  overlay (`.github/workflows/ci.yml:"- name: Render manifests"`),
  `kubeconform -strict` with **no** `-ignore-missing-schemas`
  (`scripts/kubeconform-scan.sh:"args=(-strict -summary"`), and `trivy config`
  hard-failing on **MEDIUM+** against the *rendered* output
  (`.github/workflows/ci.yml:"trivy config --exit-code 1 \ --severity MEDIUM,HIGH,CRITICAL"`).
  The workflow itself is least-privilege
  (`.github/workflows/ci.yml:"branches: [main] permissions: contents: read"`).
- **Elevation of privilege through the CI OIDC token** — `charts` and
  `image-vulnerabilities` grant `id-token: write` so they can assume the ECR
  Public pull role the `ECR_PUBLIC_PULL_ROLE_ARN` repository secret names.
  Mitigated: the grant is job-level, `scripts/tests/test_workflows.py` holds it
  to those two jobs, and `scripts/check-workflows.sh` fails a workflow-level
  grant. The role, provisioned by landing-zone, is trusted from this repo's pull
  request and main contexts and can only mint an ECR Public authorization token,
  so a pull request that obtains it gains a pull quota and no access. A pull
  request from a fork is issued no OIDC token and skips the login, and the
  role's credentials reach the login step alone, as step outputs rather than job
  environment.
- **Information disclosure of an AWS account id in the public Actions logs** —
  the pull role's ARN carries the account id that owns it, and it was read from
  a repository variable, which the runner prints unmasked in the env block of
  every step that receives it and configure-aws-credentials prints among its
  inputs. Mitigated: it is a repository secret (repository-level because the
  role trusts this repo's `pull_request` and `ref:refs/heads/main` subjects),
  the first step that receives it runs the vendored `scripts/mask-aws-ids.sh`
  as its first command so the id and the ARN are masked for the rest of the
  job, configure-aws-credentials runs with `mask-aws-account-id: true`, and the
  step fails while the name still exists as a variable.
  `scripts/check-workflow-id-masking.py` holds every workflow to that shape, and
  itself, the mask script and its core to the landing-zone bytes
  `scripts/vendored.json` records.
- **Residual (account ids)** — with debug logging on, the runner traces the
  value it reads for the leftover-variable guard before comparing it, unmasked,
  so a re-run with debug logging while the variable exists prints it; the
  `GITHUB_TOKEN` cannot list variables, so no check can catch that. The mask
  script a pull request runs is that pull request's own copy: a same-repository
  branch can edit it as it can edit the workflow, and the vendored-digest check
  fails such an edit in the same run rather than preventing it, so review of
  `scripts/` is the control (fork pull requests receive no secrets). An id that
  is in no secret the job reads, such as one in an API response, is not masked.
  Values already printed by earlier runs stay in those runs' logs until the
  runs are deleted.
- **Denial of service / drift** — ApplicationSet `syncPolicy` runs `selfHeal` +
  `prune` with a bounded retry/backoff (every default ApplicationSet's
  syncPolicy, e.g. addons-observability.yaml), so manual drift is reverted and a
  transient sync failure retries rather than wedging.
- **Residual** — CI proves manifests *render, schema-validate, and scan clean*; it
  does not prove they are *correct policy*. Branch protection + human PR review is
  the control that a malicious-but-valid change must pass, and that lives in GitHub
  settings, not this repo. CI has no cluster, so first-party CRDs
  (Platform/Tenant/ModelGateway/BudgetPolicy, Grafana) are schema-skipped
  (the skip list in scripts/kubeconform-scan.sh) and validated only against the
  real webhook out-of-band. The `id-token` grant on `charts` and
  `image-vulnerabilities` is job-wide, so every step of either job, and every
  process a step starts, can request an OIDC token, not only the step that
  assumes the pull role. Any role whose trust policy accepts this repository's
  pull request or main subject can be assumed from either job, so what the
  grant exposes is decided by those trust policies, which live outside this
  repo.

## 3. Image supply chain  (`policies/kyverno/supply-chain/`, `scripts/check-image-verification.py`, `scripts/check-digest-rewrite.sh`)

- **Spoofing / Tampering of a workload image** — a hand-pushed, branch-built or
  altered `ghcr.io/nanohype/*` image. Mitigated: `verify-images` is an
  ImageValidatingPolicy (`policies.kyverno.io/v1`) scoped to `ghcr.io/nanohype/*`
  that requires (`required: true`) both a keyless Cosign signature and an SPDX SBOM
  attestation (in-toto type `https://spdx.dev/Document`), each from the GitHub
  Actions OIDC issuer with an anchored, org-scoped `subjectRegExp` bound to a
  `release.ya?ml` workflow on `refs/tags/`, and checked against the Rekor
  transparency log. Kyverno verifies a Sigstore bundle referrer (cosign v3) when
  the image carries one and reads the legacy `.sig`/`.att` tags only when it
  carries none. Base is `validationActions: [Audit]`; the **staging and
  production overlays patch it to `[Deny]`**, blocking a failed verification at
  admission. It matches Pods, and the `pods/ephemeralcontainers` subresource
  through which `kubectl debug` adds a container, and it generates no rule for
  pod controllers (`autogen.podControllers.controllers: []`), so a Deployment
  whose template names a failing image is admitted and its pods are refused.
- **Repudiation of a weakened policy** — `kyverno test` verifies real signatures
  (policies/kyverno/tests/kyverno-test.yaml), so it proves the release identity
  admits a release-signed image and refuses a branch-signed one, but an identity
  weakened in a way both fixtures still satisfy passes it. The structural gate
  `check-image-verification.py` closes that hole on the base and on each
  supply-chain overlay as kustomize renders it, since a cluster installs the
  overlay: it fails the build if `required`, `mutateDigest` or `verifyDigest`
  flips, the issuer changes, the subjectRegExp is anything but the one release
  identity the gate holds (`SUBJECT_REGEXP`, which its unit tests check against
  accepted and refused certificate subjects), an attestor brings a root bundle,
  log key or transparency log of its own or switches the log off, the SPDX
  attestation stops being required, either validation differs from the
  expression the gate holds, compared whole, the scope narrows from
  `ghcr.io/nanohype/*`, admission-time evaluation is switched off, an image
  extractor shadows a container field, the ephemeral-container subresource
  stops being matched, a rule is generated for pod controllers, the namespace
  exclusion grows past the system namespaces, or a tier's `validationActions`
  departs from its environment's (`[Audit]` in development, `[Deny]` in staging
  and production) — run in CI (job `kyverno`).
- **Pinning** — `mutateDigest: true` in the base: admission resolves each matched
  tag to the digest it verified and rewrites the pod spec to it, at every tier,
  because an ImageValidatingPolicy pins under Audit as well as Deny.
  `verifyDigest: true` then refuses any matched image that reaches validation
  without a digest, so a pin that did not happen is a verification failure rather
  than a tag the kubelet resolves again at pull. `check-policy-validity.py` asserts
  both fields on every rendered overlay.

  That pinning is EXECUTED under real admission: `scripts/check-digest-rewrite.sh`
  (CI job `digest-rewrite`) brings up kind, applies the catalog's PriorityClasses
  and installs the pinned Kyverno chart with this catalog's values, applies each
  rendered supply-chain overlay, and requires a
  tag-only signed pod to come back pinned to `@sha256` in its init, main and
  ephemeral containers, a Deployment of the same tag to be stored with its
  template as written while the pod its ReplicaSet creates comes back pinned,
  and a branch-signed pod and ephemeral container to be denied wherever the
  overlay says Deny. The Kyverno CLI cannot establish this: it runs the
  validating path only, never the mutating webhook that writes the pin. The
  template is left alone because ArgoCD compares it with git: a pin written there
  is drift on every sync, which selfHeal and admission would rewrite in turn.

- **Residual** — third-party images (anything outside `ghcr.io/nanohype/*`) are
  unmatched and pass unsigned — their trust is the upstream registry's, not this
  policy's. The four system namespaces (`kube-system`, `kube-public`,
  `kube-node-lease`, `kyverno`) are excluded, so a nanohype image placed there is
  not verified.

  A gate exercises a signing format only through a fixture signed in it, and the
  fixtures under `policies/kyverno/tests/` carry both of cosign's formats
  (`cosign tree <image>` lists an image's legacy `.sig`/`.att` tags and any
  Sigstore bundle referrer; `policies/kyverno/tests/resources.yaml` and each
  fixture under `policies/kyverno/tests/supply-chain-digest/` state which
  format a fixture carries). The legacy path is proven both ways:
  `kyverno test` admits a legacy release signature and refuses a legacy branch
  signature, and the digest-rewrite gate denies the legacy branch-signed pod
  wherever an overlay says Deny. The bundle path is proven to admit:
  `kyverno test` admits a bundle-signed operator release and eval-runner
  release, and the digest-rewrite gate admits the bundle-signed operator tag and
  pins it. No fixture shows the bundle path refusing an untrusted signer
  identity, so that refusal rests on Kyverno's implementation. A bundle signed
  by a workflow the policy does not trust, pinned beside the release fixtures,
  is what puts that refusal under the same gates.

## 4. Admission / pod security  (`applicationsets/` managedNamespaceMetadata, `scripts/check-pod-security.py`, `policies/kyverno/{best-practices,pod-security-standards}/`)

- **Elevation of privilege** — a privileged, host-namespace or host-path pod.
  Mitigated by Pod Security Admission, the API server's own control
  (`docs/configuration/pod-security.md`):
  - Every namespace the catalog creates enforces a Pod Security Standards level,
    through each Application's `managedNamespaceMetadata` or the Namespace
    object the catalog ships. Each level is pinned at `v1.36`.
  - Most enforce `baseline`. The exceptions are falco, otel-agent, trivy-system
    and velero, which enforce `privileged`: each holds a node agent that needs
    host access.
  - Every namespace warns and audits at `restricted`.

  The **pod-security** gate (`ci.yml` job `pod-security`,
  `scripts/check-pod-security.py`) holds this in four ways:
  - It renders every ApplicationSet element's namespace metadata as the
    ApplicationSet controller does. It requires one set of labels per
    namespace, nothing on kube-system, and a level wherever the fleet lands a
    workload.
  - It evaluates every pod template the fleet renders, in every environment,
    with `k8s.io/pod-security-admission` at the level its namespace enforces.
  - It holds the pods controllers create at runtime to the level their
    namespace must keep: trivy's node collector, Velero's data movers and Argo
    Workflows' step pods.
  - It checks that the catalog renders no Gateway and no HTTP-01 issuer, whose
    pods would land where it cannot see them.
- **Elevation of privilege** — a root or unconstrained pod in a non-exempt
  namespace. Mitigated further by the organization's own rules, as Kyverno
  ValidatingPolicies, one check each: `runAsNonRoot: true`
  (`policies/kyverno/pod-security-standards/base/require-non-root.yaml:"expression: object.spec.?securityContext.?runAsNonRoot.orValue(false) == true"`),
  a CPU limit and a memory limit on every container
  (`policies/kyverno/pod-security-standards/base/require-cpu-limit.yaml:"object.spec.containers.all(c, string(c.?resources.?limits[?'cpu']"`,
  `policies/kyverno/pod-security-standards/base/require-memory-limit.yaml:"object.spec.containers.all(c, string(c.?resources.?limits[?'memory']"`),
  readiness and liveness probes on every long-running controller
  (`policies/kyverno/best-practices/base/require-readiness-probe.yaml:"object.spec.template.spec.containers.all(c, c.?readinessProbe.?periodSeconds.orValue(0) > 0)"`,
  `policies/kyverno/best-practices/base/require-liveness-probe.yaml:"object.spec.template.spec.containers.all(c, c.?livenessProbe.?periodSeconds.orValue(0) > 0)"`),
  and the five-label org tier — `app.kubernetes.io/name`, `managed-by`,
  `component`, `platform.nanohype.dev/environment`, `platform.nanohype.dev/team`
  (`policies/kyverno/best-practices/base/require-labels.yaml:"'platform.nanohype.dev/team'].all(k, k in object.metadata.?labels.orValue({})"`).
  Base is `[Audit]`; each group's **production overlay patches every
  ValidatingPolicy to `validationActions: [Deny]`** — both
  `policies/kyverno/best-practices/overlays/production/kustomization.yaml:"value: [Deny] target: group: policies.kyverno.io kind: ValidatingPolicy"`
  (require-labels and the two probe policies) and
  `policies/kyverno/pod-security-standards/overlays/production/kustomization.yaml:"value: [Deny] target: group: policies.kyverno.io kind: ValidatingPolicy"`
  (require-run-as-non-root and the two limit policies).
  `kyverno test` proves each policy passes a compliant and fails a violating
  resource (CI job `kyverno`), and `trivy config` MEDIUM+ backstops the rendered
  manifests. The **policy-admission** gate (`ci.yml` job `policy-admission`,
  `scripts/check-policy-admission.py`) renders the whole addon fleet into its
  real destination namespaces and runs `kyverno apply` against the Deny overlay,
  so an addon landing in a namespace the policies neither exclude nor let it satisfy
  fails at PR time instead of being denied at admission on a vended Deny cluster;
  it also asserts all six exclusion lists stay identical, that every namespace the
  fleet lands a workload in is on that list, that each overlay carries its tier's
  `validationActions`, validation expression, `failurePolicy: Fail` and admission
  evaluation, and — via a deliberately non-compliant canary every
  validation must deny — that the run evaluated anything at all. A ReplicaSet with
  the canary's pod template rides along, which no validation may deny.
- **Elevation of privilege — a workload exempted by a PolicyException.** An
  exception lifts the Kyverno policies it names for whatever it matches, in this
  boundary and in boundaries 3, 5 and 7. Kyverno honours one only in its own
  namespace (`addons/security/kyverno/values.yaml:"namespace: kyverno"`), so
  granting an exemption takes write access to PolicyExceptions there. One
  written in any other namespace exempts nothing: the API server stores it and
  Kyverno warns its author. In a tenant's it is refused (boundary 7). The catalog
  ships none. The
  policy-admission gate fails a render, in any environment, whose controllers
  honour exceptions without naming one namespace
  (`scripts/check-policy-admission.py:"def exception_scope_problems("`). Pod
  Security Admission reads no PolicyException.
- **Elevation of privilege — a write Kyverno admits unread.** Kyverno's ConfigMap
  lists filters, and a request one matches is admitted before any policy is
  read. A policy on such a kind registers and reads ready, and refuses nothing,
  and neither `kyverno test` nor `kyverno apply` reads the list. The chart's
  list names ReplicaSets and Bindings, which boundary 7's policies judge, so the
  catalog takes those off it
  (`addons/security/kyverno/values.yaml:"resourceFiltersExclude: - "[Binding,*,*]" - "[Pod/binding,*,*]" - "[ReplicaSet,*,*]" - "[ReplicaSet/?*,*,*]""`).
  The policy-admission gate reads the list out of the render in every
  environment and fails a filter on any kind but the few it records as judged by
  no policy, and on one of those once a policy's rules name it, unless the filter
  keeps to a namespace every exclusion list leaves out
  (`scripts/check-policy-admission.py:"def filter_problems("`). The ConfigMap can
  also name writers no policy is read for and narrow every webhook Kyverno
  registers, and a flag can have the API server admit whatever Kyverno does not
  answer. The gate fails any of those at a value other than the catalog's
  (`scripts/check-policy-admission.py:"def bypass_problems("`), which passes over
  the namespaces kube-system and kyverno, and one group of writers, the nodes.
  What holds a kubelet is the API server's own node restriction, which EKS runs:
  it reaches the pods bound to its node, and changes no label on them.
- **Residual** — a `privileged` namespace enforces nothing. Any pod admitted to
  falco, otel-agent, trivy-system or velero may run privileged with host
  access, which is why each holds only its node agent and that agent's runtime
  pods. kube-system is EKS's own namespace, and stays unlabelled.
- **Residual** — the Kyverno policies carry a fixed exclude list of platform/system
  namespaces (argocd, kyverno, cert-manager, monitoring, …) and, on the Deny
  tier, admit an UPDATE to an object that already violated them (the legacy
  `allowExistingViolations: true`, carried into each validation as an
  `oldObject` check that the policy-admission gate holds to its derived form),
  so pre-existing violators and every excluded namespace are unenforced.
  The pod-level policies match neither a ReplicationController, for which
  Kyverno 1.20's CEL autogen derives no variant, nor a ReplicaSet, so a
  non-compliant one is admitted and its Pods are refused at creation instead.
  None of the six judges a ReplicaSet, because the allowance above covers an
  update alone: a Deployment that already violated a policy rolls out through a
  ReplicaSet created anew, and refusing it would stall the rollout
  (`scripts/check-policy-admission.py:"def judge_replica_set("`). Development
  stays `[Audit]`. A fork tightening posture should shrink the exclude list and
  promote `[Deny]` earlier.

## 5. Secrets  (`addons/bootstrap/secret-stores/`, `catalog/druid/chart/templates/externalsecret.yaml`)

- **Information disclosure** — a plaintext secret committed to a (public) catalog.
  Mitigated by construction: secrets are pulled at runtime from AWS Secrets Manager
  via a `ClusterSecretStore` with **no auth block and no static keys** — the
  operator authenticates through an EKS Pod Identity association
  (`addons/bootstrap/secret-stores/cluster-secret-store.yaml:"provider: aws: service: SecretsManager"`).
  Workloads reference only Secrets Manager keys, never literals
  (`catalog/druid/chart/templates/externalsecret.yaml:"remoteRef: key: {{ .Values.secrets.metadata }} property: username"`;
  the druid keystore password is read back through an env var,
  `catalog/druid/values.yaml:"druid.server.https.keyManagerPassword=${env:DRUID_TLS_KEYSTORE_PASSWORD}"`).
  Cloud IAM is externalized too: the agent operator's `role-arn` is injected from
  a **cluster-Secret annotation**, so the AWS account ID never lands in git
  (`applicationsets/addons-agent-operator.yaml:"eks.amazonaws.com/role-arn: '{{ index .metadata.annotations "eks-agent-platform/operator-role-arn" }}'"`).
  `no-placeholders.sh` blocks the JVM `changeit` default and `FILL_ME`-class
  sentinels from shipping as config.
- **Elevation of privilege — a tenant reading with the controller's identity.**
  The External Secrets controller reads Secrets Manager, and its generators
  mint tokens and call out, with one identity for every namespace: the Pod
  Identity role landing-zone binds its ServiceAccount to. Every External
  Secrets kind reaches Secrets Manager with that role: an ExternalSecret
  through a store, the cluster store included; a SecretStore whose provider
  names no credentials, which External Secrets falls back to the controller's
  for; a PushSecret, which writes with it; and a generator. In an
  agent-platform tenant's namespace each would read or write any secret that
  role can, another tenant's included. Mitigated, in two layers. A
  ValidatingPolicy denies, on every environment, in a namespace carrying the
  tenant labels, a create or update of any kind in `external-secrets.io` or a
  group under it, from any identity, as eks-agent-platform's ADR 0003
  specifies. The External Secrets controller's own updates, which add and
  remove its finalizers on what is already there, are skipped before Kyverno
  is called, so a tenant's teardown never waits on Kyverno for them, once
  Kyverno has registered the condition on the policy's own webhook, which a
  live cluster has yet to show (`docs/runbooks/troubleshooting.md`, item 11). The
  policy matches every group and narrows to External Secrets' own by a match
  condition, so a group a later release adds is refused with the rest
  (`policies/kyverno/identity/base/restrict-tenant-external-secrets.yaml:"request.kind.group.endsWith('.external-secrets.io')"`),
  and matches no delete, which the namespace controller makes as it empties a
  tenant's namespace. The secret-store gate fails a tree where no Deny policy
  under that selector refuses every kind so, or where one matches a delete
  (`scripts/check-secret-store-refs.py:"def refuses_tenant_external_secrets("`).
  And the cluster store's conditions admit every namespace but one carrying
  both of the labels the tenant fence selects a tenant's namespace by
  (`addons/bootstrap/secret-stores/cluster-secret-store.yaml:"values: [eks-agent-platform]"`),
  which the same gate holds to that fence's selector, failing an
  ApplicationSet patch that reaches them
  (`scripts/check-secret-store-refs.py:"def rules_out("`). The Kyverno suite
  runs the policy as a tenant's workload, Argo CD's application controller,
  the eks-agent-platform operator, the External Secrets controller and a
  tenant ServiceAccount named like it, with a ConfigMap to show a kind outside
  those groups left alone
  (`policies/kyverno/tests/tenant-external-secrets/`). A tenant's secret
  material comes from its own role, scoped to its own prefix, never through
  the controller's.
- **Residual** — a ClusterSecretStore or ClusterGenerator belongs to no
  namespace, so the policy leaves both to RBAC, which grants a tenant on the
  namespace tier no cluster-scoped kind; the catalog ships no ClusterGenerator,
  and one it shipped would be open to any namespace's ExternalSecret, though
  no tenant can write one. The controller's creates are refused in a tenant's
  namespace with everyone's, a GeneratorState among them, but that is not what
  keeps a ClusterGenerator out, since the ECR and STS generators keep no
  state: what keeps one out is that no ExternalSecret naming it can be written
  there. The policy refuses writes, not what is already there: a store or
  ExternalSecret written in a tenant's namespace before it landed keeps
  working until deleted, but for an ExternalSecret naming the cluster store,
  whose conditions refuse it. It reads the writer's username alone, as the
  fence does: a release that renames the controller's ServiceAccount has its
  updates refused until the policy moves with it, which holds a tenant's
  teardown on the finalizers the controller can no longer remove. Deletes are
  not matched, as ADR 0003 words its rules for writes that create or change an
  object, so a tenant's teardown never waits on Kyverno, and a tenant can
  delete an External Secrets object already in its namespace. The one that
  reaches past the namespace is a PushSecret written there before the policy
  landed: with `deletionPolicy: Delete`, External Secrets 2.15.0's enum beside
  the default `None`, the controller deletes the secret it pushed when the
  PushSecret goes. No tenant can write a PushSecret now, so only one already
  there is exposed. The rule's `resources: ["*"]` names no subresource, so a
  write to an object's `/status` goes unmatched; only the controller writes
  that status, what it reads and writes is named in the spec, and
  eks-agent-platform's tenant sync role grants no External Secrets kind.
- **Residual** — the architecture is backstopped by an enforced scan: a
  **gitleaks** job scans the working tree on every PR and push (`ci.yml`
  `secrets` job), failing the build on a committed credential — so a raw secret
  pasted into a values file does not merge. gitleaks is pattern- and
  entropy-based, so a novel secret format it has no rule for can still slip; a
  fork handling real secrets should pair it with GitHub push-protection and
  narrow its allowlist to the repo's known example values.

## 6. Agent platform governance  (`addons/ai-platform/`, `dashboards/agent-platform/alerting/agent-platform.yaml`)

- **Elevation of privilege (an over-privileged LLM)** — there is no bundled agent
  runtime to over-privilege. Agents are Deployments running the tenant's own image
  under the tenant ServiceAccount, so an agent holds exactly the tenant's grants and
  nothing more, and its actions appear in the audit log under the tenant's identity.
  The catalog ships no cluster-admin-bound tools ServiceAccount and no admin-token
  MCP that a values flag could switch back on. That is the point of omitting a
  bundled runtime rather than shipping one with its dangerous options defaulted
  off: a surface that does not exist needs no refusal, and a refusal is only safe
  for as long as everyone keeps making it correctly.
  Model access is an explicit `allowedModels` allowlist, not a family wildcard
  (`addons/ai-platform/agent-platform/base/platform.yaml:"allowedModels: - us.anthropic.claude-sonnet-5"`),
  and operator sessions cap at 1h
  (`addons/ai-platform/agent-platform/base/platform.yaml:"sessionRoleMaxDurationSeconds: 3600"`).
- **Denial of service (runaway spend)** — a two-tier budget with
  `killSwitchEnabled: true` and `alertThresholdsPercent: [50,80,100]`
  (`addons/ai-platform/agent-platform/base/platform.yaml:"killSwitchEnabled: true alertThresholdsPercent: [50, 80, 100]"`).
  Grafana alerts **page** the instant the kill-switch stamps
  (`dashboards/agent-platform/alerting/agent-platform.yaml:"title: AgentKillSwitchFired"`),
  when a stamped kill-switch has still not suspended its Platform three budget
  ticks later
  (`dashboards/agent-platform/alerting/agent-platform.yaml:"title: AgentKillSwitchUnrouted"`),
  when a budget breaches its hard cap
  (`dashboards/agent-platform/alerting/agent-platform.yaml:"title: AgentBudgetHardCapBreached"`),
  when a budget cannot read its spend, so it is not evaluated and its
  kill-switch cannot fire, on every cluster but hub, development and staging,
  where that opens a ticket
  (`dashboards/agent-platform/alerting/agent-budget-read.yaml:"title: AgentBudgetSpendUnreadable"`),
  and when evals regress
  (`dashboards/agent-platform/alerting/agent-platform.yaml:"title: AgentEvalBelowThreshold"`).
  They open a **ticket** when spend crosses an alert threshold
  (`dashboards/agent-platform/alerting/agent-platform.yaml:"title: AgentBudgetThresholdCrossed"`),
  when a budget has gone two hours without being evaluated, so its kill-switch
  cannot fire
  (`dashboards/agent-platform/alerting/agent-platform.yaml:"title: AgentBudgetEvaluationStale"`)
  and when evals go stale or never run
  (`dashboards/agent-platform/alerting/agent-platform.yaml:"title: AgentEvalStale"`,
  `dashboards/agent-platform/alerting/agent-platform.yaml:"title: AgentEvalNeverRan"`).
  Each links the recovery runbook, `docs/runbooks/ai-platform-budget-killswitch.md`,
  but AgentBudgetEvaluationStale, which links eks-agent-platform's runbook for a
  stale budget.
- **Information disclosure / tampering (one Platform's evals reaching
  another's)** — the eval-reports bucket is shared by every Platform. The
  operator runs each Platform's evals under its own `eval-<platform>`
  ServiceAccount in the eval runtime namespace (`eval-runner`), bound by EKS Pod
  Identity to a `<cluster>-<platform>-eval` role that can read only
  `<platform>/manifests/*` and write only `<platform>/runs/*` in that bucket, and
  submits no run until the Platform reports `EvalIdentityReady=True`. This
  catalog configures no eval ServiceAccount or role ARN
  (`applicationsets/addons-agent-operator.yaml`).
- **Information disclosure (a model route left on an old guardrail)** — the
  environment's Bedrock guardrail is landing-zone's to publish and the
  operator's to apply: the operator reads its id and version from SSM and puts
  it on every ModelGateway route for which neither the route nor its gateway
  names one. A read that fails, or that finds no numbered version, keeps the
  guardrail read before, so a version published after it never reaches the
  routes while no gateway's status changes. Each such read opens a **ticket**
  (`dashboards/agent-platform/alerting/agent-guardrail-read.yaml:"title: AgentBaselineGuardrailUnreadable"`),
  which links eks-agent-platform's runbook for the baseline guardrail.
- **Residual** — Bedrock applies no inline guardrail to an imported or an
  embedding model, so a route the operator knows to be either carries none. One
  to an embedding model it does not recognize, left at `task: chat`, is sent the
  guardrail and refused. A route whose stored guardrailRef names no numbered
  version carries none, and does not fall back to the environment's. Nor does a
  route that names no guardrail on a cluster whose environment publishes none: a
  read that finds none opens the ticket above only where the operator already
  holds one. The gateway's `GuardrailUnenforced` condition names each route
  served without a guardrail, and no alert reads it. The operator takes a route's
  `task` at its word: a chat model's route declared `task: embeddings` is served
  without a guardrail, and the condition calls it an embedding model. The CRD
  refuses that declaration on an `anthropic` route alone.
- **Denial of service (the operator unwatched)** — every alert on the operator's
  own metrics, its absence page among them
  (`dashboards/agent-platform/alerting/agent-operator.yaml:"title: OperatorMetricsAbsent"`),
  reads what the node agent scrapes from the operator's `:8080`. The operator
  chart's CiliumNetworkPolicy admits that port from the pods this catalog names
  and no others (`addons/ai-platform/operator/values.yaml:"metricsScrapers: - namespace: otel-agent"`),
  so an agent whose labels drifted from that list would be refused, and the
  absence page would say so. The operator admits the same pods to every
  Platform's namespace, on port 19001 alone, where a gateway's Envoy proxy serves
  its metrics (`addons/ai-platform/operator/values.yaml:"ports: [19001]"`), and
  nothing pages when one of those scrapes stops.
- **Denial of service / information disclosure (a metrics page a tenant serves)** —
  the node agent scrapes any pod annotated for it, in the process that reads
  Falco's counter and tails the node's logs, and a tenant's own ingress policy can
  admit the agent to any of its pods. Such a pod could answer with a page that
  unpacks past the agent's memory, or with a redirect that has the agent fetch an
  address the tenant's own egress fence refuses. Mitigated: in a Platform's namespace
  that job reads the gateways' Envoy proxies and no other pod
  (`addons/observability/otel-agent/values.yaml:"regex: envoy;proxy;envoy-gateway;envoy"`),
  told by the labels `restrict-gateway-proxy-labels` keeps to the pods Envoy
  Gateway makes. In every namespace it drops a page past 16 MB unpacked or 100,000
  samples, and follows no redirect
  (`addons/observability/otel-agent/values.yaml:"body_size_limit: 16MB"`,
  `addons/observability/otel-agent/values.yaml:"follow_redirects: false"`).
- **Residual** — those limits hold for one page. About ten pages just inside them
  on one node get the agent there killed, and until it is back that node's logs go
  uncollected and its Falco counter unread. A gateway holds at most 15 routes, so
  its proxy's page would need over 6,000 samples for each to reach a limit. Two
  other pods still could: one the label policy failed to refuse, and an annotated
  one outside the Platforms' namespaces, such as a Druid tenant's in
  `druid-<name>`.
- **Residual (elevation of privilege)** — the operator's ClusterRole may create a
  RoleBinding in any namespace and bind the two ClusterRoles its tenants' syncs
  use, `eks-agent-platform-tenant-sync` and `eks-agent-platform-vcluster-sync`.
  Beside the ClusterRoles and ClusterRoleBindings it already writes, that lets
  whoever controls the operator give an account exec on any pod and every Secret,
  as eks-agent-platform's ADR 0003 records.
- **Residual** — this repo only **declares** the `BudgetPolicy` / `Platform` /
  `ModelGateway` CRs and the alert rules. The *enforcement* — measuring spend,
  suspending a Platform, revoking IRSA — is the eks-agent-platform operator (a
  separate repo). The alert PromQL runs in CI, on Prometheus's engine, against the
  series its tests in `dashboards/tests/` load, and is correct only if each
  selector matches the series KSM emits.
  The eval run RBAC the operator chart installs is shared by every Platform's
  runs: it binds the `eval-runner` namespace's ServiceAccount group to `get` on
  every EvalSuite and `get`/`patch` on every EvalSuite's status, cluster-wide, so a
  run can rewrite another Platform's score. The per-Platform role separates
  Platforms inside the bucket and nowhere on the Kubernetes side.

## 7. Multi-tenancy  (`catalog/druid/chart/templates/role.yaml`, `policies/kyverno/networking/base/restrict-tenant-network-policies.yaml`, `policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml`, `policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml`, `policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml`, `policies/kyverno/identity/base/restrict-tenant-role-bindings.yaml`, `policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml`, `policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml`)

- **Elevation of privilege / cross-tenant reach** — one tenant reaching another's
  workloads. Mitigated: each tenant deploy is expected to land in its own
  `druid-<name>` namespace, and the tenant chart's Roles are namespace-scoped with
  **enumerated verbs, never `"*"`** so a new API verb does not silently widen the
  grant
  (`catalog/druid/chart/templates/role.yaml:"They are enumerated, never "*", so a grant does not widen with new API verbs."`).
  Each Role carries one need: discovery, leader election, or the overlord's task
  runner. Each is bound only to the ServiceAccounts whose pods have that need
  (`catalog/druid/chart/templates/rolebinding.yaml:"$holders := dict "discovery" (list "historical" "broker" "overlord")"`).
  None grants Secrets, so a
  compromised broker or router cannot read the tenant's Secrets through the API.
  Kyverno admission (boundaries 3-4) applies fleet-wide across tenant namespaces.
- **Residual** — namespace + RBAC scoping is soft isolation on shared nodes; it is
  **not** a NetworkPolicy or node-level boundary. Per-tenant IAM isolation
  (Pod Identity, one role per tenant) is minted by **landing-zone**, not this repo —
  a cross-repo dependency a fork must keep intact. Within a tenant, RBAC cannot
  narrow the discovery Role's pod patch to the caller's own pod. Two accounts also
  carry more than one process. The coordinator shares druid-broker with the broker
  and the router, and every task pod shares druid-overlord with the overlord, so
  those pods hold leader election and the task runner as well. Separating them
  takes new ServiceAccounts that landing-zone associates with the query and
  ingestion roles.
- **Residual** — Druid's Jetty runs with its strict SNI host check off
  (`catalog/druid/values.yaml:"druid.server.http.enforceStrictSNIHostChecking=false"`),
  so it no longer refuses a request whose Host
  its certificate does not name. TLS and the requested client certificate are
  unchanged. The kubelet probes each pod and the overlord reaches each peon at
  the pod's IP, which the chart's one certificate cannot carry, and with the
  check on no pod became Ready. Turning it back on needs a Host header on each
  probe, stable FQDNs for the broker and router, and per-pod certificates that
  carry the pod IP for peons. `scripts/check-druid-runtime.py` fails a render
  that turns it on before then.

- **Tampering / elevation of privilege — a tenant widening its own egress.** An
  agent-platform tenant's egress is fenced by the policies the eks-agent-platform
  operator writes into its namespace, so a model call leaves through the tenant's
  gateway and the instance metadata endpoint stays out of reach. Network policies
  are additive allow-lists, so one the tenant writes, through its GitOps or any
  other way it reaches the API server, can only widen that fence: an allow-all
  egress NetworkPolicy, a CiliumNetworkPolicy opening egress to the world, a
  CiliumEnvoyConfig taking over a Service's traffic, a CiliumEndpoint claiming an
  identity for an address. Deleting one of the operator's policies widens it as
  surely. Mitigated: a ValidatingPolicy denies, on every environment, in a
  namespace carrying the operator's tenant labels, any write or delete of a
  namespaced `cilium.io` object, a create or update of a NetworkPolicy that
  declares egress, and any change to or delete of a network object the operator
  labels as its own, by anyone but the operator
  (`policies/kyverno/networking/base/restrict-tenant-network-policies.yaml:"request.userInfo.username == 'system:serviceaccount:eks-agent-platform:operator'"`).
  Cilium's agent and operator writing the `cilium.io` kinds never reach Kyverno:
  the policy's match condition skips them on its webhook, as eks-agent-platform's
  ADR 0003 excepts them. Kubernetes deletes with the namespace: the namespace
  controller deletes anything as it empties one, which is how eks-agent-platform
  tears a tenant down. It is the one Kubernetes controller excepted, as the ADR
  has it: the garbage collector, deleting a CiliumEndpoint whose pod is gone, is
  refused and retries, since Cilium's agent deletes a pod's endpoint as the pod
  goes and Cilium's operator collects one the agent could not. A
  NetworkPolicy declaring ingress alone stays the tenant's, to write and to
  delete, since the operator's contract has a tenant chart ship one for what its
  application serves. It does not rest on the tenant's AppProject, which
  eks-agent-platform owns. The Kyverno suite runs it as the operator, Cilium's
  agent and operator, the namespace controller, the garbage collector, a
  tenant's workload, tenant ServiceAccounts named like the operator's and
  Cilium's, and Argo CD's application controller creating, overwriting and
  deleting (`policies/kyverno/tests/tenant-network-policies/`), each test naming
  an object under one operation, which the harness holds
  (`scripts/kyverno-test.sh:"each test names an object under one operation"`),
  and the policy-admission gate fails an overlay that renders it at anything but
  Deny (`scripts/check-policy-admission.py:"BOUNDARY_GROUPS = ["networking", "identity"]"`).
  The policy-validity gate fails one that does not render it, as it does for every
  policy file here (`scripts/check-policy-validity.py:"def _check_delivered("`).
- **Residual** — the policy reads the namespace's labels, the writer's username,
  the label the operator puts on its own objects and the policy's declared
  directions. A CiliumClusterwideNetworkPolicy, which belongs to no namespace, is
  left to RBAC. An update is refused when the object it replaces declared egress
  or carried the operator's label, so it cannot strip either first, but the
  Kyverno CLI hands an update one object twice, so no case shows that half; a
  delete is read off the object it removes, and the suite's deletes show that. A
  NetworkPolicy declaring egress with no rule allows nothing and could not widen
  the fence, and is refused all the same, as the conservative reading. A tenant
  may create an ingress-only NetworkPolicy wearing the operator's label, since a
  create replaces nothing to read the label off; it opens nothing an unlabelled
  one would not, and leaves only the operator to change or delete it. A
  tenant's ingress policy can admit any caller to its own pods, which is the
  contract. The exempt usernames are the ServiceAccounts the operator and cilium
  charts create as this catalog installs them, and the one kube-controller-manager
  runs the namespace controller as; a release that renames one is refused here
  in every environment until the list moves with it. The policy fails closed, so while Kyverno cannot answer nobody but Cilium writes
  these kinds in a tenant's namespace, and a tenant namespace's deletion waits
  for it; Cilium's own writes are skipped before the call, so its endpoint
  updates for tenant pods carry on. Until Argo CD syncs a tenant's
  Applications as a ServiceAccount of the tenant's own (sync impersonation,
  which landing-zone's Argo CD settings turn on), they write as the
  application controller, which holds every verb, so a tenant Application can
  bind itself any namespaced role; this policy holds the network kinds whoever
  writes them.

- **Elevation of privilege — a tenant pod passing for its gateway.** The
  operator's `gateway-egress` opens TCP 443 to any address for the pods carrying
  Envoy Gateway's three proxy labels (`app.kubernetes.io/name: envoy`,
  `app.kubernetes.io/component: proxy`, `app.kubernetes.io/managed-by:
  envoy-gateway`), which is what makes a tenant's gateway its one route to a
  model. Envoy Gateway runs a Gateway's proxies in the Gateway's own namespace, the
  tenant's, so a tenant pod carrying the same labels would take the same egress,
  and a path to Bedrock past the gateway's guardrail and attribution. Mitigated: a
  ValidatingPolicy denies, on every environment, in a tenant namespace, a create
  or update of an object carrying the three labels, on itself or, for a
  Deployment or ReplicaSet, in its pod template, unless the link of the chain
  that makes its kind wrote it, as eks-agent-platform's ADR 0003 specifies: a
  Deployment from Envoy Gateway's ServiceAccount, a ReplicaSet from the
  deployment controller, and a Pod from the ReplicaSet controller
  (`policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml:"'system:serviceaccount:envoy-gateway-system:envoy-gateway'"`).
  A Pod and a ReplicaSet keep a label written through their status, and a Pod
  takes the labels of the Binding that places it. So a status write that
  completes the three on either, and a Binding carrying any one of them, is
  refused whoever makes it; a status write that leaves them as they were is
  skipped in a match condition, Kubernetes' controllers' among them
  (`policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml:"- name: not-a-status-write-that-keeps-them"`).
  Envoy AI Gateway's controller annotates the proxy's Pods and its Deployment's
  pod template as an extproc config or its sidecar changes; its updates of a
  Pod or a Deployment that keep the three labels as they were, on the object
  and in its pod template, are skipped in a match condition, and its creates,
  and any update that adds or changes a label, are refused with everyone's
  (`policies/kyverno/networking/base/restrict-gateway-proxy-labels.yaml:"- name: not-ai-gateways-annotation"`).
  A StatefulSet, DaemonSet, Job, CronJob or PodTemplate wearing the labels in
  its template is not matched; a pod its controller makes is refused at the
  Pod link, where only the ReplicaSet controller is admitted. The Kyverno suite
  runs it as each link of that chain, writing its own kind and the others, as a
  StatefulSet's controller, Argo Rollouts' controller, the scheduler, Envoy AI
  Gateway's controller, a tenant's workload and Argo CD's application controller,
  with the labels on an object, on its pods and on a Binding, a tenant
  relabelling a Pod and a ReplicaSet already there, and an object in a namespace
  the policy does not select
  (`policies/kyverno/tests/gateway-proxy-labels/`).
- **Residual** — the Kyverno CLI hands an update the same object as old and new,
  and names no subresource, so no suite row can show Envoy AI Gateway's
  controller adding a label in an update, or a status write. The match-condition
  tests run the policy's conditions through the API server's own webhook matcher
  on distinct old and new objects instead, and hold that such an update, and a
  status write that completes the labels, is sent to Kyverno while the controller's
  annotation, and a status write that keeps the labels, is not
  (`policies/kyverno/tests/gateway-proxy-labels/match-conditions.yaml`,
  `task validate:match-conditions`); what Kyverno then decides of a write sent
  to it is the suite's to show, except of a status write, whose refusal no
  suite row can run. The chain is named by username, and the two controllers' are
  the ones the controller manager writes as when each controller runs with its
  own ServiceAccount; a controller manager running on one identity would have
  every proxy Pod refused. A pod carrying two of the three labels is admitted,
  since `gateway-egress` does not select it. A Deployment or ReplicaSet written
  before the policy landed is not read again, since background evaluation is off,
  and keeps making labelled pods through the controllers the policy admits until
  it is deleted (`docs/runbooks/troubleshooting.md`, item 10, lists them). The label
  test is a match condition, so the API server calls Kyverno for a write
  carrying the labels alone, once Kyverno has registered the condition on the
  policy's own webhook, as above. Those fail closed: while Kyverno cannot answer, no
  proxy object is written in a tenant namespace, which stops the tenant's
  gateway from scaling or recovering, while every other write goes on, the
  status writes of a proxy already running among them.
  Kubernetes' garbage collector is not in the chain. A foreground or orphaning
  delete of a proxy object, or of the Gateway that owns it, waits on the
  collector to remove a finalizer or an owner reference from each proxy object
  the delete reaches, and the policy refuses that update, so the delete waits
  until each object holding the finalizer is deleted again in the background,
  when the API server takes it off itself (`docs/runbooks/troubleshooting.md`,
  item 10). Envoy Gateway, the operator and the namespace controller all delete
  in the background, which waits on no such update.

- **Elevation of privilege — a tenant acting as an account the platform writes
  in its namespace.** Besides the tenant runtime account its workloads run as,
  eks-agent-platform writes two ServiceAccounts in a tenant's namespace that the
  tenant must not act as: the Platform's `argocd-sync`, which Argo CD syncs the
  tenant's Applications as once sync impersonation is on, and its gateway's
  `<platform>-gateway`, which Envoy Gateway's proxy runs as and EKS Pod Identity
  binds to the tenant role. The tenant sync role grants Pods and Secrets, and
  RBAC grants a kind and a verb, not which account a pod runs as or which type a
  Secret is. So a tenant could run a pod as either account, or write a
  `kubernetes.io/service-account-token` Secret naming one, which Kubernetes fills
  with a token that does not expire and works from outside the cluster after
  every pod is gone. Mitigated, as eks-agent-platform's ADR 0003 specifies, by
  two ValidatingPolicies that deny on every environment in a tenant namespace,
  each skipping what it admits before Kyverno is called. One refuses a create or
  update of a token Secret from any identity but Kubernetes' own writers: the
  token controller, which writes as the controller manager itself, the API
  server recording a token's last use, and the legacy token cleaner
  (`policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml:"'system:kube-controller-manager',"`).
  ADR 0003 excepts the vcluster syncer there as well, but vcluster 0.36.1 writes
  no token Secret on the host
  (`policies/kyverno/identity/base/restrict-tenant-token-secrets.yaml:"turns a virtual token Secret into an Opaque one"`),
  so that policy excepts nothing for it. The other refuses a create or update of
  a Pod, or of a workload whose pod template, naming any account but the tenant
  runtime one, the namespace's default included, unless a writer ADR 0003
  excepts wrote it: the operator; Envoy Gateway, for its proxy's Deployment; the
  Kubernetes controller that makes that kind from a template, each excepted for
  the kind it makes; the vcluster syncer, for the Pods it syncs into its own
  namespace
  (`policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml:"request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':vc-vcluster')"`);
  and the vcluster Application, for its control plane's StatefulSet, which
  runs as the syncer's account, in its own namespace
  (`policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml:"request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':argocd-vcluster-sync' &&"`).
  An ephemeral container runs as its pod's account, so adding one to a pod
  under another account is refused alike, to every writer but the syncer,
  which syncs those a vcluster's pods gain
  (`policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml:"resources: [pods/ephemeralcontainers]"`).
  Envoy AI Gateway's controller annotates the proxy's Pods and its Deployment's
  pod template as an extproc config or its sidecar changes; its updates of a
  Pod whose spec stays as it was, or of a Deployment whose pod template's spec
  does, are skipped in a match condition, and its creates, its writes of any
  other kind, and any update that changes what the pods run are refused with
  everyone's
  (`policies/kyverno/identity/base/restrict-tenant-pod-service-accounts.yaml:"- name: not-ai-gateways-annotation"`).
  A kind another controller turns into pods, a KEDA ScaledJob among those the
  tenant sync role grants, is refused where that controller writes the Job or
  Pod. A tenant on the namespace tier cannot pass for the syncer: a pod under an
  account named after the syncer's is refused, and so is a token for one. The
  token suite runs its policy as a tenant's workload, its Applications as Argo
  CD's application controller and as the sync ServiceAccount, the operator,
  accounts named like the syncer's and the cleaner's, and each of Kubernetes'
  writers, with Secrets of other types left alone
  (`policies/kyverno/tests/tenant-token-secrets/`). The pod suite runs its
  policy as a tenant's workload, its Applications, the operator, Envoy Gateway,
  Envoy AI Gateway's controller and a tenant writing its annotations, each of
  Kubernetes' workload controllers writing its own kind and another,
  the syncer and the vcluster Application each in its own namespace and
  another's and on a kind it does not write, and an account named like a
  controller's, over every kind it matches, under the runtime account, the
  Platform's accounts, a chart's own, the default and the field's deprecated
  alias, and runs its match conditions on the ephemeral containers a tenant,
  the operator, a workload controller and the syncer add
  (`policies/kyverno/tests/tenant-pod-service-accounts/`).
- **Residual** — The vcluster Application is excepted as the identity
  eks-agent-platform's operator gives it, `argocd-vcluster-sync`, in a project
  of its own, and Argo CD syncs as it only once sync impersonation is on. Until
  landing-zone turns impersonation on, the Application syncs as Argo CD's
  application controller, so the pod policy refuses its write of a vcluster's
  control-plane StatefulSet and a vcluster-tier Platform cannot install or
  upgrade its vcluster. Under eks-agent-platform's vcluster sync role
  `argocd-vcluster-sync` holds the syncer's rights, exec on pods among them; no
  tenant Application reaches it, since on that tier the Platform's own project
  names no destination on the host. Until Argo CD syncs a tenant's
  Applications as the tenant's own ServiceAccount, an Application can bind
  itself a namespaced role that impersonates any ServiceAccount there or
  requests a token for one, as ADR 0003 records, so the policies close the pod
  and the token Secret and no more. A token Secret written before the policies
  landed keeps working until it is deleted (`docs/runbooks/troubleshooting.md`,
  item 12), and a workload written before them keeps making pods through the
  controllers the pod policy excepts until it is deleted (item 13 lists them).
  The writers are named by username, as the
  fence's are: a Kubernetes release that moved one would have its writes
  refused until the policies move with it, and so would a vcluster release that
  began writing token Secrets on the host; a controller manager running on one
  identity would have every pod a workload makes refused. Kubernetes' garbage
  collector is not among the writers, so a foreground or orphaning delete
  reaching a pod or workload under another account waits on an update the pod
  policy refuses, as the proxy labels' do. Each policy's tests are match
  conditions, so the API server calls Kyverno for a write the policy refuses
  alone, once Kyverno has registered the conditions on the policy's own webhook
  (`docs/runbooks/troubleshooting.md`, item 11). While Kyverno cannot answer, no
  token Secret is written in a tenant namespace, and no pod or workload under
  another account but by the writers excepted, and everything else is. The
  Kyverno CLI hands an update the same object as old and new, so no pod suite
  row can show Envoy AI Gateway's controller changing what the pods run in an
  update. The match-condition tests run the pod policy's conditions through the
  API server's own webhook matcher on distinct old and new objects instead, and
  hold that such an update is sent to Kyverno while the controller's
  annotation is not
  (`policies/kyverno/tests/tenant-pod-service-accounts/match-conditions.yaml`).
- **Elevation of privilege — a tenant handing its grants to a subject outside
  its namespace.** eks-agent-platform's tenant sync role grants RoleBindings, so
  that a tenant can bind its own Roles to its own accounts, and RBAC cannot hold
  a binding's subjects to the namespace. A tenant Application could bind its
  grants, or the tenant sync role itself, to `system:authenticated`, a User or
  another namespace's ServiceAccount, which would then write in the tenant's
  namespace as its syncs do. Mitigated: a ValidatingPolicy denies, on every
  environment, in a tenant namespace, a create or update of a RoleBinding naming
  a User, a Group other than the namespace's own
  `system:serviceaccounts:<namespace>`, or a ServiceAccount of another
  namespace, whoever writes it, as eks-agent-platform's ADR 0003 specifies
  (`policies/kyverno/identity/base/restrict-tenant-role-bindings.yaml:"- name: reaches-outside-the-namespace"`).
  A ServiceAccount named without a namespace is the binding's own, as RBAC reads
  it. The test is a match condition, so a binding within the namespace, the
  operator's `argocd-sync` among them, never waits on Kyverno. The Kyverno suite
  runs the policy as the tenant's sync identity, Argo CD's application
  controller and the operator, over every kind of subject, one of them outside
  beside the namespace's own (`policies/kyverno/tests/tenant-role-bindings/`).
- **Residual** — a binding written before the policy landed keeps its subjects
  until it is changed or deleted (`docs/runbooks/troubleshooting.md`, item 14);
  the policy evaluates admission alone, since a background scan would need
  Kyverno's reports controller to read every RoleBinding. It holds who a
  binding names, not what it grants: until Argo CD syncs a tenant's
  Applications as the tenant's own ServiceAccount, one can bind its own
  accounts any namespaced role, as ADR 0003 records. While Kyverno cannot
  answer, no binding that reaches outside is written in a tenant namespace,
  once Kyverno has registered the condition on the policy's own webhook
  (`docs/runbooks/troubleshooting.md`, item 11).
- **Elevation of privilege — a tenant setting policy in its own namespace.**
  Kyverno has namespaced policies as well as the cluster-wide ones this catalog
  writes. One applies to every write in its namespace, whoever makes it, and one
  that generates or deletes acts through Kyverno's own controllers. The policies
  above hold a tenant's namespace by who writes an object and what it says, so
  what Kyverno does there is the platform's to say. Mitigated: a
  ValidatingPolicy denies, on every environment, in a tenant namespace, a create
  or update of any kind in `kyverno.io` or a group under it, whoever writes it,
  a PolicyException among them
  (`policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml:"request.kind.group.endsWith('.kyverno.io')"`).
  It leaves out the reports Kyverno's own controllers write there, and an update
  that changes neither spec, labels nor annotations, which is how a foreground
  delete of one already there finishes
  (`policies/kyverno/identity/base/restrict-tenant-kyverno-policies.yaml:"- name: not-an-update-that-leaves-it-as-it-was"`).
  The Kyverno suite runs the policy as a tenant's workload, Argo CD's application
  controller, the eks-agent-platform operator and Kyverno's own controllers, over
  kinds of both of today's groups, one in a group a later release adds, one whose
  group only ends in the same letters, a report, a delete, and a namespace the
  policy does not select, and the match-condition tests run its conditions on
  updates that change each part and none
  (`policies/kyverno/tests/tenant-kyverno-policies/`).
- **Residual** — a policy or an exception written before this one landed stays
  until it is deleted, and a policy keeps acting (`docs/runbooks/troubleshooting.md`,
  item 15). Kyverno admits an UpdateRequest without reading any policy, so one can
  still be written there: it is work Kyverno queues for itself, and Kyverno reads
  the ones in its own namespace alone. While Kyverno cannot answer, none of these
  kinds is written in a tenant namespace, once Kyverno has registered the
  condition on the policy's own webhook (`docs/runbooks/troubleshooting.md`,
  item 11).
- **Tampering — the labels that say whose a namespace is.** The operator labels
  every namespace it creates for a tenant: that it is a tenant's, which
  Platform, tenant, team, persona and environment it is for, and the Pod Security
  level its pods are held to. They are the operator's record of the tenant, so
  the operator alone changes them. Mitigated: a ValidatingPolicy denies, on every
  environment, an update that adds, changes or removes one of them on a namespace
  carrying the operator's tenant labels, from anyone but the operator
  (`policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml:"- name: changes-the-operators-labels"`).
  The three Pod Security version labels, which the operator leaves unset, are
  held with them: nobody else sets or changes one, and anyone may take one off.
  A write to a namespace's status or finalize subresource carries its labels as
  well, so the policy matches those writes too
  (`policies/kyverno/identity/base/restrict-tenant-namespace-labels.yaml:"resources: [namespaces, namespaces/status, namespaces/finalize]"`).
  It matches updates alone, so creating and deleting a namespace never reach it.
  An update that leaves all of these labels as they were is skipped in a match
  condition, whoever makes it: Argo CD's own label and tracking annotation, a
  team's label, and what the namespace controller and the garbage collector write
  while a namespace is deleted. The match-condition tests run the policy through
  the API server's own webhook matcher on distinct old and new objects, over
  every label the policy holds, as the operator, another ServiceAccount of its
  namespace, Argo CD's application controller, Kubernetes' controllers, an
  administrator and two ServiceAccounts of the tenant's namespace, and hold what
  its refusal says
  (`policies/kyverno/tests/tenant-namespace-labels/match-conditions.yaml`). The
  Kyverno suite shows a create and a delete left out
  (`policies/kyverno/tests/tenant-namespace-labels/created-and-deleted/`).
- **Residual** — the policy rewrites nothing already there. The operator puts
  its own labels back on its next pass. It neither sets a Pod Security version
  label nor takes one off, so one that is there when it labels the namespace, or
  when the policy lands, stays until somebody takes it off, as anyone may
  (`docs/runbooks/troubleshooting.md`, item 16). The labels are named one by one,
  so one that a later operator release adds goes into the policy with that
  release. The operator is named by username, as the fence's writers are: a
  release that renames its ServiceAccount moves the policy with it, or has its
  own changes to the labels refused. The two tenant labels alone make a namespace
  a tenant's here, whether or not a Platform has it. While Kyverno cannot answer,
  only the operator changes the labels, and every other update of the namespace
  goes on, once Kyverno has registered the conditions on the policy's own webhook
  (`docs/runbooks/troubleshooting.md`, item 11).

## 8. Denial of service / availability  (`catalog/druid/`)

- **Denial of service** — a node drain or rolling upgrade taking a stateful role
  fully offline. Mitigated: one PodDisruptionBudget per long-running druid role
  (`catalog/druid/chart/templates/poddisruptionbudget.yaml:"(list "broker" "router" "coordinator" "overlord" "historical")"`)
  and soft topology spread across zones
  (`catalog/druid/chart/templates/_helpers.tpl:"define "druid.component.topologySpread""`).
  The resource-limit ValidatingPolicies (boundary 4) cap noisy-neighbor
  consumption.
- **Residual** — HA is per-role and single-cluster: PDBs self-gate on `replicas>1`
  (`catalog/druid/chart/templates/_helpers.tpl:"if and $pdb.enabled (gt $replicas 1)"`),
  topology spread is `ScheduleAnyway` (advisory, not hard), and there is no
  cross-region or cross-cluster failover in the catalog. Regional resilience is a
  substrate/landing-zone concern.

## 9. Runtime detection  (`addons/security/falco/`, `addons/security/trivy-operator/`, `dashboards/falco/alerting/falco.yaml`)

- **Elevation of privilege / tampering** — a workload that admission let
  through doing at runtime what admission cannot see: escaping its container,
  dropping a binary and running it, executing from memory. Detected, not
  prevented, by Falco on every spoke node, evaluating the stable, incubating and
  sandbox rule sets at priority `info` and above (`scripts/check-falco-rule-floor.py`
  holds that floor). A match at priority Critical or above pages through
  `FalcoCriticalDetection`, from Falco's per-rule match counters
  (`falcosecurity_falco_rules_matches_total`, scraped by the node agent's `falco`
  job). The event itself is the JSON line Falco writes to Loki;
  `docs/runbooks/falco-detection.md` is the response. A floor-tier cluster has
  no Grafana rules. There landing-zone pages on Falco's event records, which
  the floor gateway writes to the cluster's CloudWatch Logs group, and opens a
  ticket from the same counter, which the gateway writes to CloudWatch.
  `contracts/falco-floor-page.json` records the log group, the form of a record,
  the container name and the priorities the page reads, and
  `contracts/falco-floor-alarm.json` the namespace, name, dimensions and
  priorities the ticket alarm reads.
  `scripts/check-falco-floor-alarm.py` holds the node agent, the floor gateway
  and Falco to both, the ticket's priorities to the page's, and the gateway to
  keeping a series' first value, which for this counter is the rule's first
  match on that node.
- **Information disclosure** — Falco's webserver on `:8765` serves its health
  checks and its `/metrics`, whose per-rule match counters tell whoever reads
  them which rules are firing on a node, and so what is being seen. The Falco
  chart can carry no NetworkPolicy. `addons/security/falco-resources/` holds the
  port, in a CiliumNetworkPolicy, to the node the pod runs on and the node
  agent's `falco` job, and Falco's pods take no other ingress. The node is
  Cilium's `host` entity: the kubelet's probes, and any process or pod on that
  node's host network. `scripts/check-cilium-policies.py` holds the policy to
  the pods the fleet renders: its selector to Falco's, its peer to the node
  agent's DaemonSet, which the policy names (`nanohype.dev/peers`) and selects
  by every label that DaemonSet's controller selects its pods by, its port to
  one Falco serves, and its entities to `host`.
- **Known-vulnerable or weakened workloads** — an image running with a HIGH or
  CRITICAL vulnerability that has a published fix, a workload or RBAC grant that
  admission let through and that weakens the cluster, a secret left in an image.
  Reported, not prevented, by trivy-operator on every spoke cluster. It scans the
  images of every running workload outside `kube-system`, `kube-public` and
  `kube-node-lease` for HIGH and CRITICAL vulnerabilities with a fix (CRITICAL only
  in development), and a vulnerability report expires after 24 hours, so each
  workload is scanned again daily. Its config-audit, RBAC-assessment,
  infra-assessment, exposed-secret and cluster-compliance scanners run as well,
  all on at the chart's defaults. Which images the catalog pins is decided at
  merge, by CI's `image-vulnerabilities` job; trivy-operator reports on what is
  running.
- **Residual** — detection without prevention: Falco reports the action after it
  happens and blocks nothing. Matches below Critical are logged and page nobody.
  A floor-tier cluster pages only through landing-zone's alarms, which this
  catalog feeds and does not define, and has none where landing-zone's
  `enable_cluster_alarms` is off. The page reads Falco's event records, once per
  detection, along a route `contracts/falco-floor-page.json` records:
  `scripts/check-falco-floor-alarm.py` holds this side of it, and landing-zone
  the filter's. The counter's ticket can open again for a detection already
  raised. The gateway writes each Falco series as the difference from the last
  value it holds for it; a replica holds none after it restarts, and every five
  minutes it drops the value of any series it has gone five minutes without. So
  a gateway restart, a node agent reconnecting to the other replica, or a gap of
  five minutes or more between the two can write matches again, up to a series'
  whole count since Falco started. A scrape of `:8765` the policy refuses, or
  that fails for any other reason, loses the counter's route alone, the
  full-tier Grafana page and the floor-tier CloudWatch ticket: Falco still
  matches and logs, and the floor-tier log page still fires. When no Falco on
  a full-tier cluster reports, whether Falco is down on every node, the policy
  on `:8765` refuses the node agent, or the agent's job is broken, a page says
  so (`dashboards/falco/alerting/falco.yaml:"title: FalcoMetricsAbsent"`), and
  a node whose scrape has failed for ten minutes while the others report opens
  a ticket (`dashboards/falco/alerting/falco.yaml:"title: FalcoScrapeFailing"`).
  A node with no Falco target for fifteen minutes, no Falco pod running there or
  no node agent, opens a ticket naming it
  (`dashboards/falco/alerting/falco.yaml:"title: FalcoNodesUnscraped"`).
  A kernel ring buffer that drops events produces no matches and so no page.
  trivy-operator's findings stay in the cluster as report resources
  (VulnerabilityReport, ConfigAuditReport and their siblings): nothing scrapes
  its metrics endpoint, so its dashboard shows nothing and no finding pages
  anyone.

## What this model excludes

- **The running cluster and its substrate** — EKS control plane, node security,
  Terraform state, org guardrails: owned by the
  [landing-zone threat model](https://github.com/nanohype/landing-zone/blob/main/docs/threat-model.md).
- **Per-tenant IAM** — IRSA/Pod Identity role minting and the agent-iam boundary
  are provisioned by landing-zone; this catalog only *consumes* the role ARNs.
- **Agent-platform enforcement logic** — the budget reconciler, kill-switch
  suspension, and admission webhook live in the eks-agent-platform operator repo;
  this catalog declares the CRs and the alerts, not the controller that acts on them.
- **Sigstore infrastructure** — Fulcio, Rekor and the GitHub OIDC issuer are
  trusted as published; CI exercises verification against them over the network
  (jobs `kyverno` and `digest-rewrite`) but does not model their compromise.
- **Application-layer threats inside tenant workloads** (druid, agent code).
