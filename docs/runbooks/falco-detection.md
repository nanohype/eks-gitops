# Runbook — Falco critical detection

**Severity**: page, and a ticket for one node's scrape or for nodes with no Falco target. **Alerts**: `FalcoCriticalDetection`, `FalcoMetricsAbsent` ([below](#falco-reports-nothing)), `FalcoScrapeFailing` ([below](#one-nodes-scrape-fails)) and `FalcoNodesUnscraped` ([below](#nodes-with-no-falco-target)) (`dashboards/falco/alerting/falco.yaml`). **Scope**: full-tier spoke clusters. Falco runs on every spoke node; Grafana-managed rules exist only where the cluster has Amazon Managed Grafana and AMP.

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
2. **Can the node agent reach it?** `addons/security/falco-resources/` admits `:8765` from the node the pod runs on, which is Cilium's `host` entity (the kubelet's probes, and any process or pod on the node's host network), and from the node agent's `falco` job, and from nothing else. A Falco that is up and ready while the series is absent points at that policy, or at the agent:

   ```bash
   kubectl get ciliumnetworkpolicy -n falco
   kubectl logs -n otel-agent -l app.kubernetes.io/instance=otel-agent --tail=200 | grep -i falco
   ```

3. **Is the agent's job working?** A scrape error naming the falco job, or no falco target at all, means the job in `addons/observability/otel-agent/values.yaml` stopped finding Falco's pods.

The alert resolves on its own once any Falco pod's series reaches AMP again. A Critical match during the gap is still in Loki, and in the Falco pod's own log if Loki missed it: read it back once the cause is fixed.

## One node's scrape fails

`FalcoScrapeFailing` opens a ticket for one target, a node's Falco pod, whose scrape has failed for ten minutes: the node agent's `up` series for its `falco` job reads 0. Falco there still matches and logs, but `FalcoCriticalDetection` reads the counter this scrape carries, so a Critical match on that node pages nobody until it is read again. The ticket names the node, the pod and the cluster.

1. **Is that node's Falco serving?** `kubectl get pod -n falco <pod> -o wide`, then `kubectl logs -n falco <pod> -c falco`. A pod crash-looping, or not ready, is a Falco to fix.
2. **Is the node agent refused?** A Falco that is up and ready while the scrape fails points at the policy on `:8765`, which admits the node agent by its namespace and labels: compare `kubectl get ciliumnetworkpolicy -n falco falco -o yaml` with the labels on the node agent's pod on that node. `scripts/check-cilium-policies.py` holds the policy to the labels the charts render, so a drift between them is a label set on the cluster by hand, or a chart that moved without its policy.
3. **Is it the agent?** The agent pod on that node logs every failed scrape of its `falco` job, with the error.

The ticket clears once a scrape of that target succeeds. Read the matches Falco logged during the gap back from Loki.

## Nodes with no Falco target

`FalcoNodesUnscraped` opens a ticket for the cluster when Falco's DaemonSet should run on more nodes than the node agents have a Falco target on, and has for fifteen minutes. The DaemonSet's count is kube-state-metrics' `kube_daemonset_status_desired_number_scheduled`, so a node Falco is not meant to run on is never counted. Each node agent finds the Falco pod on its own node, so a node with no target has no running Falco pod, or no node agent. A Critical match there pages nobody. The ticket names the cluster and not the node, because neither count carries one.

1. **Which nodes?** In the cluster's Grafana, Explore against its AMP: `kube_node_info unless on(node) up{job="falco",namespace="falco"}` lists the nodes with no Falco target. On the cluster, `kubectl get daemonset -n falco falco` shows the desired and ready counts, and `kubectl get pods -n falco -o wide` where the pods run.
2. **Is Falco's pod there?** A node with no Falco pod, or one pending or not running, is the DaemonSet's to fix: `kubectl describe pod -n falco <pod>` for its events, or `kubectl describe daemonset -n falco falco` when no pod was created.
3. **Is the node agent there?** A node whose Falco runs while it has no target points at the agent: `kubectl get pods -n otel-agent -o wide` for that node.

The ticket clears once every node Falco should run on has a target again. A target whose scrape fails is `FalcoScrapeFailing`'s, not this ticket's.

## What this alert does not cover

- **Priorities below Critical.** Error, Warning, Notice and Informational matches are logged to Loki and page nobody.
- **Floor-tier clusters.** Their metrics leave as CloudWatch EMF, and they carry no Grafana rules. landing-zone pages from Falco's event records instead: `<cluster>-falco-critical-event` alarms on a metric filter that counts records from the `falco` container at Emergency, Alert or Critical in the cluster's CloudWatch Logs group, `/aws/otel/<cluster>/logs`, where `contracts/falco-floor-page.json` says the floor gateway writes them. A second alarm, `<cluster>-falco-critical-count`, reads Falco's rule-match counter where `contracts/falco-floor-alarm.json` says the gateway writes it, and opens a ticket as a backup. `scripts/check-falco-floor-alarm.py` holds the node agent, the gateway and Falco to both contracts. landing-zone creates both only where its cluster alarms are on (`enable_cluster_alarms`); a floor-tier cluster with them off has no Falco page and no ticket. Answer the page with the steps above, reading the event from the log group rather than from Loki.
- **Which node has no Falco target, or a Falco not keeping up.** `FalcoMetricsAbsent` pages when no Falco on the cluster reports, `FalcoScrapeFailing` tickets a node whose Falco pod is there and unscraped, and `FalcoNodesUnscraped` tickets the cluster when nodes Falco should run on have no target, without naming them. A kernel ring buffer that drops events produces no matches and no page.

## Related

- [threat-model.md §9](../threat-model.md) — runtime detection's place in the model
- [troubleshooting.md](./troubleshooting.md) — general addon failures
