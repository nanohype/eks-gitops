# AI Platform — Budget, Kill-Switch, and Model Access

Operational runbook for the AI platform's cost controls and model-access
guardrails. The behavior here is enforced by the `eks-agent-platform` operator;
this doc describes what the operator actually does so on-call can read a status,
predict what will happen, and recover a suspended platform.

The manifests live in `addons/ai-platform/agent-platform/base/platform.yaml`
(the `Tenant`, `Platform`, `BudgetPolicy`, and `ModelGateway` CRs).

## The two-tier budget

Cost is bounded at two levels:

| CR | Field | Scope |
|----|-------|-------|
| `Tenant` (`platform.nanohype.dev`) | `spec.aggregateMonthlyBudgetUsd` | ceiling across every Platform the tenant owns |
| `BudgetPolicy` (`governance.nanohype.dev`) | `spec.monthlyUsd` | per-Platform cap, referenced by `spec.platformRef` |

A `BudgetPolicy` also carries `killSwitchEnabled` and
`alertThresholdsPercent` (e.g. `[50, 80, 100]`).

## How spend is measured

The budget reconciler computes month-to-date spend as the **sum of two
sources**:

1. **CUR-tagged spend** (Athena, month-to-date) — the authoritative billed
   number, partitioned and therefore lagging.
2. **In-flight invocation cost** (CloudWatch, trailing 24h) — covers the CUR
   partition lag so a spike in the last day still counts.

`percentOfBudget = (curSpend + inflightSpend) / monthlyUsd`.

Two degradation paths are deliberate and non-fatal:

- **No cost-pipeline outputs in SSM** (dev/test, or a cost pipeline that failed
  to apply) → Athena is "not configured", CUR falls back to `0`, and only the
  CloudWatch in-flight number is used. The operator cannot tell the two causes
  apart, so it counts every such tick as unreadable spend (below).
- **CloudWatch outage** → the in-flight portion zeroes out; the (stale) Athena
  CUR value is still used rather than blocking the whole reconcile.

The current reading is written to `BudgetPolicy.status`:
`currentSpendUsd`, `percentOfBudget`, `lastReconciled`, and a
`BudgetReconciled` condition.

## When spend cannot be read

The operator counts each tick on which it could not read a policy's spend on
`agents_budget_spend_unreadable_total`, and `AgentBudgetSpendUnreadable` fires on
it: a ticket on hub, development and staging clusters, where BudgetPolicies
may run with no cost pipeline by design, and a page on every other, production
and any cluster whose environment label is missing, empty or unknown included.
On such a tick the budget is not evaluated against real spend, so the
kill-switch cannot fire. Three things count:

- **A reconcile that failed.** `BudgetReconciled` is `False` with reason
  `ReconcileFailed`, and its message names the error, usually a query refused
  somewhere on the cost path. eks-agent-platform's
  [cost-access component](https://github.com/nanohype/eks-agent-platform/blob/main/terraform/components/cost-access/README.md)
  lists the grants that query needs. Without KMS `GenerateDataKey` on the
  account's cost key, every query fails when it writes its results. If the message
  names a kill-switch event the operator could not publish, the spend was read, and
  it is past the ceiling with nothing suspended. Suspend the tenant by hand, as in
  [step 2 below](#a-kill-switch-that-fired-and-never-suspended).
- **No cost-pipeline outputs in SSM.** The policy reconciles without error, with
  a CUR leg of zero. The alert stays until the cost pipeline publishes its outputs.
- **No cluster name.** The operator refuses to start without one, so this is a
  second guard. If it fires, every policy fails at once.

The alert clears two hours after the last unread tick.

```bash
# Why the last tick failed, if it did
kubectl get budgetpolicy <name> -n <namespace> \
  -o jsonpath='{.status.conditions[?(@.type=="BudgetReconciled")]}'
```

## Alerts vs. the kill-switch — different thresholds

**These are not the same number.** Alerts fire at the configured
`alertThresholdsPercent`; the kill-switch fires much later, at a hard **120%**.

| Event | Trigger | Effect |
|-------|---------|--------|
| Alert | crossing a value in `alertThresholdsPercent` **upward** (e.g. 50→80) | `BudgetReconciled` condition reason `ThresholdCrossed`, message names the threshold. Advisory — nothing is suspended. |
| Kill-switch | `percentOfBudget >= 120` **and** `killSwitchEnabled` **and** not already fired | fires once; suspends the platform (below) |

The alert only fires on an upward crossing relative to the last recorded
`status.percentOfBudget`, so a steady-state reconcile at 85% does not re-alert
every tick.

## What the kill-switch actually does

When the threshold is met the operator publishes **one** EventBridge event and
records that it fired:

- Event bus: the operator's configured kill-switch bus
  (`KillSwitchEventBusName`; empty ⇒ **log-only mode**, see below).
- Event: `source = governance.nanohype.dev/budget`, `detail-type = BudgetBreach`,
  detail carries `platformId`, `namespace`, `budgetPolicy`, `monthlyUsd`,
  `currentSpendUsd`, `percentOfBudget`, `severity: critical`.
- `BudgetPolicy.status.killSwitchFiredAt` is stamped and the
  `BudgetReconciled` condition flips to `False` / reason `KillSwitchFired`.

The terraform-managed bus has a rule targeting a **suspension Step Functions
state machine**, which:

1. flips `Platform.status.phase` → `Suspended`,
2. revokes the platform's IRSA permissions, and
3. scales its AgentFleets to zero.

Mechanically, suspension is driven by a **`suspended` tag on the tenant IAM
role**: while that tag is present the operator skips reattaching the role's
baseline managed policy, so the role keeps its identity but loses its grants.
The Platform then reports:

- `status.phase: Suspended`, `status.suspendedAt`, `status.suspendedReason`
- condition `Suspended = True`, reason `KillSwitchActive`
- new AgentSandbox sessions are torn down (reason `PlatformSuspended`)

**Log-only mode:** if no kill-switch bus is configured, the operator does *not*
suspend anything — it only records the `KillSwitchFired` status condition. Ops
alerting fires from the condition. Use this in environments without the
governance EventBridge/SFN wiring.

## A kill-switch that fired and never suspended

`AgentKillSwitchUnrouted` pages when the kill-switch fired at least three budget
ticks ago and the last tick found the Platform still not `Suspended`. The
operator reports it on the BudgetPolicy's `KillSwitchUnrouted` condition, and
from the tick that turns it `True` it publishes the breach event again, with
backoff and five times at most. Until one of those lands the spend ceiling is
not enforced. If the operator cannot publish the event at all, its tick fails
before it writes the condition, and `AgentBudgetSpendUnreadable` fires instead of
this.

1. **Read the Platform's phase.** `Suspended` means a later event landed since
   the last tick, and the page clears on the next one to finish. That is at most
   an hour away in production, unless ticks are failing, and then
   `AgentBudgetSpendUnreadable` is firing as well. If there is no such Platform,
   delete its BudgetPolicy: nothing updates the condition any more, and the page
   would stay. Anything else, go on.

2. **Suspend the tenant by hand.** Look at its role's tags first. If the
   `platform.nanohype.dev/suspended` tag is already there, the chain worked and it
   is the operator that has not acted; keep that for step 3. Then tag the role and
   detach the baseline policy its Bedrock access comes from. In that order: the
   operator attaches the policy again to a role that is not tagged, and does not
   detach it from one that is. The tag counts only with the value `true`.

   ```bash
   # The name of the tenant's role
   kubectl get platform <name> -n <namespace> \
     -o jsonpath='{.status.iamRoleArn}' | sed 's#.*/##'

   aws iam list-role-tags --role-name <role>
   aws iam tag-role --role-name <role> \
     --tags Key=platform.nanohype.dev/suspended,Value=true
   aws iam list-attached-role-policies --role-name <role>
   aws iam detach-role-policy --role-name <role> --policy-arn <baseline policy>
   ```

   On its next reconcile, about a minute later, the Platform turns `Suspended`
   and its AgentFleets scale to zero. Wait until its phase says so. If it does
   not, a Platform with `spec.attribution` still reaches Bedrock through a second
   role, which the operator would have closed. Detach the baseline policy from
   that one as well:

   ```bash
   # The name of the session role, empty without spec.attribution
   kubectl get platform <name> -n <namespace> \
     -o jsonpath='{.status.sessionRoleArn}' | sed 's#.*/##'
   ```

3. **Find where the chain broke.** The event goes to the kill-switch bus, whose
   rule starts the suspension state machine, which tags the role. If the role
   carried the tag before step 2, the chain worked, and it is the operator that
   has not acted on it: read its logs for the Platform. If it did not, take them
   in that order: the operator's logs for a failed publish, the rule's
   `Invocations` and `FailedInvocations` metrics, then the state machine's
   executions.

In log-only mode nothing suspends by design, so this fires three ticks after
every `AgentKillSwitchFired`. In either mode it also clears once the kill-switch
is re-armed (step 2 below).

## Recovery — un-suspending a platform

The kill-switch fires **once** (`killSwitchFiredAt == nil` guard), so recovery
is a deliberate, auditable action, not an automatic reset:

1. **Deal with the spend.** Either the month rolls over (spend resets) or raise
   `BudgetPolicy.spec.monthlyUsd` (and the `Tenant.spec.aggregateMonthlyBudgetUsd`
   if that ceiling is also hit). Raise them in Git, in the environment's
   overlay under `addons/ai-platform/agent-platform/overlays/`, and let the
   Application sync. It syncs with self-heal on, so a `kubectl edit` of either
   spec is reverted at the next reconcile. Wait until `status.lastReconciled` is
   later than your change and `status.percentOfBudget` reads under 120: re-armed
   over it, the switch fires again on the next tick. A tick that fails writes
   neither, so an old `lastReconciled` means the percentage is old too, and may be
   from before the spend went over.
2. **Re-arm the kill-switch, before you remove the tag.** Clear the stamp and
   the two fields that count its re-publishes, which a second firing would
   otherwise start from:

   ```bash
   kubectl patch budgetpolicy <name> -n <namespace> --subresource=status --type=merge \
     -p '{"status":{"killSwitchFiredAt":null,"killSwitchRefireCount":null,"killSwitchLastRefireAt":null}}'
   ```

   With the tag gone and the stamp still set, the next budget tick finds a
   Platform that should be suspended and is not, whatever its spend. It pages
   `AgentKillSwitchUnrouted`, and it can publish the breach event again, which
   suspends the tenant a second time.
3. **Remove the `suspended` tag** from the tenant IAM role, named by the last part
   of `Platform.status.iamRoleArn`
   (`aws iam untag-role --role-name <role> --tag-keys platform.nanohype.dev/suspended`).
   On the next Platform reconcile the operator sees `Suspended: false`, sets
   `phase: Ready`, clears `suspendedAt`/`suspendedReason`, and reattaches the
   baseline policy. IRSA grants and AgentFleet scaling come back with it.

Verify recovery: `Platform.status.phase == Ready`, `Suspended` condition gone,
and a fresh AgentSandbox session schedules.

## Model access — allowlist and routing

Two independent controls bound which models an agent can reach. **Neither is
optional guardrail decoration — an agent cannot invoke a model absent from
either.**

- **`Platform.spec.identity`** is the IAM allowlist and the tighter of the two
  controls. Set *either* `allowedModels` (explicit model IDs — preferred) *or*
  `allowedModelFamilies` (a whole family); the admission webhook enforces they
  are mutually exclusive. Prefer `allowedModels`: a family allowlist admits
  every future model in that family automatically. This renders a
  bedrock-model-scoping IAM policy; when scoped, the Platform reports
  `ModelAccessScoped = True`.

- **`ModelGateway.spec.routes`** (`agents.nanohype.dev`) maps a logical route
  name (`reason`, `cheap`, …) to a `modelId` and a `rateLimit` (requests/min).
  Routes are how callers select a model by intent; the allowlist is what makes
  a route *permitted*.

**To add a model** you must touch **both**: add the `modelId` to
`Platform.spec.identity.allowedModels`, then add a `ModelGateway` route for it.
Adding only a route leaves the model IAM-denied; adding only the allowlist entry
leaves callers with no route to select it. State `modelSource` and `task` on the
route even at their defaults: Argo CD compares the route list whole, so a default
the API server fills in reads as drift.

**Each chat route also carries a Bedrock guardrail:** the route's `guardrailRef`,
else the gateway's `defaultGuardrailRef`, else the one landing-zone publishes for
the environment. A ref names the guardrail by id or ARN, and by a numbered
`version`. A stored ref without a version is not passed over for the next one: its
route is served with no guardrail. Bedrock applies no inline guardrail to an
embedding or an imported model, so declare `task: embeddings` on a route to an
embedding model, and on no other: it takes a chat model's guardrail off. The
gateway's `GuardrailUnenforced` condition names every route served without a
guardrail, and why.

## Quick status reference

```bash
# Budget state for a platform
kubectl get budgetpolicy <name> -o jsonpath='{.status}'
#   currentSpendUsd, percentOfBudget, killSwitchFiredAt, conditions

# Is a platform suspended, and why?
kubectl get platform <name> -o jsonpath='{.status.phase} {.status.suspendedReason}'

# Model access scoping + suspension conditions
kubectl get platform <name> -o jsonpath='{range .status.conditions[*]}{.type}={.reason} {end}'
```
