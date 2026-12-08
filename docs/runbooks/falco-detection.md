# Runbook — Falco critical detection

**Severity**: page, and a ticket for one node. **Alerts**: `FalcoCriticalDetection`, `FalcoMetricsAbsent` ([below](#falco-reports-nothing)) and `FalcoNodeUnreported` ([below](#one-nodes-falco-reports-nothing)) (`dashboards/falco/alerting/falco.yaml`). **Scope**: full-tier spoke clusters. Falco runs on every spoke node; Grafana-managed rules exist only where the cluster has Amazon Managed Grafana and AMP.

## What fired

A Falco rule at priority Critical or above matched on one node. The alert carries four labels:

| Label | Meaning |
| --- | --- |
| `rule_name` | The Falco rule that matched, verbatim |
| `priority` | Falco's number for the level: `0` Emergency, `1` Alert, `2` Critical |
| `node` | The node the match happened on |
| `cluster` | The cluster that node belongs to, from the gateway's external label |

The value is how many times the rule matched on that node in the last ten minutes. When the rule had never matched on that node before, it is the count since Falco started there.

The rule sets loaded are the stable, incubating and sandbox tiers at priority `info` and above (`addons/security/falco/values.yaml`; `scripts/check-falco-rule-floor.py` holds the floor). Most Critical-level rules in them describe a container escape, a binary dropped and run inside a container, or execution from memory. Treat a page as an intrusion until the event says otherwise.

## First five minutes

1. **Read the event.** Falco writes every match as one JSON line on its stderr, which reaches Loki with the rest of the pod logs. In Grafana Explore, on the Loki datasource:

   ```logql
   {k8s_namespace_name="falco"} |= "<rule_name>"
   ```

   `output` is the sentence the rule formats. `output_fields` carries what that sentence names: typically the process and its command line, the user, the container and its image, and the Kubernetes namespace and pod.

2. **Name the workload.** The namespace and pod in `output_fields` are the workload that did it, not the Falco pod that saw it.

3. **Decide whether it is explained.** An operator's own debug session, a break-glass action or a known job can match a Critical rule. If someone can account for it now, go to [A known cause](#a-known-cause). Otherwise continue.

## An unexplained detection

- **Keep the evidence.** Do not delete the pod first: its filesystem, its process tree and its logs are the evidence, and a deleted pod takes them with it. Record the event JSON, `kubectl get pod -o yaml` and `kubectl logs` (with `--previous` if it restarted) before anything changes.
- **Stop the spread.** Cordon the node so nothing new schedules onto it: `kubectl cordon <node>`.
- **Escalate** to whoever owns security response for the cluster, with the event, the workload and the timeline.
- **Look for siblings.** The same rule on another node is a second page with a different `node` label. Query Loki without the rule filter for everything Falco wrote about the same pod or image in the last hour.

## A known cause

Fix the rule, not the alert. Pausing `FalcoCriticalDetection` silences every Critical rule on every node.

- A workload that legitimately does what the rule describes gets an exception on that rule, scoped to that workload, in a local rules file. The chart's `customRules` value mounts files into `/etc/falco/rules.d`, which `falco.rules_files` already loads last, so a local definition wins.
- Keep the exception as narrow as the cause: the namespace, image and process, not the whole rule.
- Lowering a rule's priority below Critical to stop the page is the same as disabling it for paging. Do that only with the security owner's agreement, and say so in the change.

## A page with no event behind it

The rule fires on a counter rising and on a counter series that did not exist ten minutes earlier, because Falco writes a rule's counter only once that rule has matched. A series the node agent fails to scrape for more than five minutes reads as new when scraping resumes, and pages once.

If Loki shows no matching line in the window, check the node agent and Falco on that node:

```bash
kubectl get pods -n otel-agent -o wide --field-selector spec.nodeName=<node>
kubectl get pods -n falco -o wide --field-selector spec.nodeName=<node>
```

A restart or a gap in either explains the page. The alert resolves by itself ten minutes later.

On a floor-tier cluster the page comes from Falco's own event records, once per detection, unaffected by gateway restarts. landing-zone's counter alarm, `<cluster>-falco-critical-count`, opens a ticket beside it, and the ticket can open with no new event behind it. The floor gateway writes each Falco series as the difference from the last value it holds for it, and keeps a series' first value, so that a rule's first match reaches CloudWatch. A gateway replica holds no values after it restarts. Every five minutes it also drops the value of any series it has gone five minutes without. Three things can therefore make the gateway write matches it has already written, up to a series' whole count since Falco started:

- a gateway restart;
- a node agent reconnecting to the other replica;
- a gap of five minutes or more between a node agent and the gateway.

A ticket with no page beside it is one of these. The event is the earlier one, already in the log group.

## Falco reports nothing

`FalcoMetricsAbsent` fires when no Falco pod's metrics have reached AMP for five minutes. It reads `falcosecurity_falco_version_info`, which Falco writes on every scrape. `FalcoCriticalDetection` reads the same scrape, so until the series is back a Critical match on this cluster pages nobody. Its page carries no `cluster` label, because `absent()` returns only the labels its selector fixes. Each cluster evaluates its rules in its own Amazon Managed Grafana workspace, and the incident's Grafana links go to the workspace that sent it, so they name the cluster.

1. **Is Falco running?**

   ```bash
   kubectl get pods -n falco -o wide
   kubectl get daemonset -n falco
   ```

   Pods crash-looping or pending on every node mean Falco itself is down. Read `kubectl logs -n falco <pod> -c falco` for a driver or rules load failure.
2. **Can the node agent reach it?** `addons/security/falco-resources/` admits `:8765` to the kubelet's probes and the node agent's `falco` job only. A Falco that is up and ready while the series is absent points at that policy, or at the agent:

   ```bash
   kubectl get ciliumnetworkpolicy -n falco
   kubectl logs -n otel-agent -l app.kubernetes.io/instance=otel-agent --tail=200 | grep -i falco
   ```

3. **Is the agent's job working?** A scrape error naming the falco job, or no falco target at all, means the job in `addons/observability/otel-agent/values.yaml` stopped finding Falco's pods.

The alert resolves on its own once any Falco pod's series reaches AMP again. A Critical match during the gap is still in Loki, and in the Falco pod's own log if Loki missed it: read it back once the cause is fixed.

## One node's Falco reports nothing

`FalcoNodeUnreported` opens a ticket when Kubernetes lists a node and no Falco series from it has reached AMP for 15 minutes, while the rest of the cluster's Falco reports. A detection on that node pages nobody until it is back. It names the node, and fires only while some Falco still reports: with none reporting, `FalcoMetricsAbsent` pages once instead.

```bash
kubectl get pods -n falco -o wide --field-selector spec.nodeName=<node>
kubectl get pods -n otel-agent -o wide --field-selector spec.nodeName=<node>
```

A Falco pod missing, pending or crash-looping there is the cause: read its `falco` container's log for a driver or rules load failure. A Falco pod that is ready points at the node agent on that node, or at the policy on `:8765`, as in the steps above. The ticket resolves once that node's Falco series reaches AMP again.

## What this alert does not cover

- **Priorities below Critical.** Error, Warning, Notice and Informational matches are logged to Loki and page nobody.
- **Floor-tier clusters.** Their metrics leave as CloudWatch EMF, and they carry no Grafana rules. landing-zone pages from Falco's event records instead: `<cluster>-falco-critical-event` alarms on a metric filter that counts records from the `falco` container at Emergency, Alert or Critical in the cluster's CloudWatch Logs group, `/aws/otel/<cluster>/logs`, where `contracts/falco-floor-page.json` says the floor gateway writes them. A second alarm, `<cluster>-falco-critical-count`, reads Falco's rule-match counter where `contracts/falco-floor-alarm.json` says the gateway writes it, and opens a ticket as a backup. `scripts/check-falco-floor-alarm.py` holds the node agent, the gateway and Falco to both contracts. landing-zone creates both only where its cluster alarms are on (`enable_cluster_alarms`); a floor-tier cluster with them off has no Falco page and no ticket. Answer the page with the steps above, reading the event from the log group rather than from Loki.
- **A Falco not keeping up.** `FalcoMetricsAbsent` pages when no Falco on the cluster reports, and `FalcoNodeUnreported` opens a ticket when one node's does not. A Falco whose kernel ring buffer drops events still reports, produces no matches for what it dropped, and pages nobody.

## Related

- [threat-model.md §9](../threat-model.md) — runtime detection's place in the model
- [troubleshooting.md](./troubleshooting.md) — general addon failures
