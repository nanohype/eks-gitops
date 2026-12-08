package rendertest

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"text/template"

	"github.com/Masterminds/sprig/v3"
	"go.yaml.in/yaml/v4"
)

// The dashboards ApplicationSet sets AgentBudgetSpendUnreadable's severity from
// the cluster Secret's environment label: page in production, where an unread
// budget guards live spend, and ticket on every other cluster. The patch replaces
// the severity of the first rule in the agent-platform-budget-read group, so it
// is right only while that group holds that one rule. These tests render the
// committed patch the way the ApplicationSet controller does, for every
// environment, and hold the group to the rule the patch names.

const (
	budgetReadGroup    = "agent-platform-budget-read"
	budgetReadRule     = "agent-platform-budget-spend-unreadable"
	budgetReadSeverity = "/spec/rules/0/labels/severity"
)

func TestBudgetReadSeverityFollowsTheEnvironment(t *testing.T) {
	patch := loadDashboardsPatch(t, "GrafanaAlertRuleGroup", budgetReadGroup)
	for env, want := range map[string]string{
		"production":  "page",
		"staging":     "ticket",
		"development": "ticket",
		"hub":         "ticket",
	} {
		t.Run(env, func(t *testing.T) {
			labels := map[string]string{"environment": env, "cluster_name": "alpha", "region": "us-west-2"}
			ops := renderPatch(t, patch, labels, map[string]string{})
			if len(ops) != 1 || ops[0].Op != "replace" || ops[0].Path != budgetReadSeverity {
				t.Fatalf("the patch renders %+v, want one replace of %s", ops, budgetReadSeverity)
			}
			if ops[0].Value != want {
				t.Fatalf("on a %s cluster the patch sets severity %v, want %s", env, ops[0].Value, want)
			}
		})
	}
}

func TestBudgetReadGroupHoldsOnlyTheRuleThePatchNames(t *testing.T) {
	path := filepath.Join("..", "..", "dashboards", "agent-platform", "alerting", "agent-budget-read.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var group struct {
		Kind     string `yaml:"kind"`
		Metadata struct {
			Name string `yaml:"name"`
		} `yaml:"metadata"`
		Spec struct {
			Rules []struct {
				UID    string            `yaml:"uid"`
				Labels map[string]string `yaml:"labels"`
			} `yaml:"rules"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &group); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if group.Kind != "GrafanaAlertRuleGroup" || group.Metadata.Name != budgetReadGroup {
		t.Fatalf("%s holds %s %q, want GrafanaAlertRuleGroup %q", path, group.Kind, group.Metadata.Name, budgetReadGroup)
	}
	if len(group.Spec.Rules) != 1 || group.Spec.Rules[0].UID != budgetReadRule {
		t.Fatalf("group %s holds %d rule(s), want only %s: the patch replaces rule 0's severity",
			budgetReadGroup, len(group.Spec.Rules), budgetReadRule)
	}
	if got := group.Spec.Rules[0].Labels["severity"]; got != "page" {
		t.Fatalf("the rule's written severity is %q, want production's, page", got)
	}
}

// loadDashboardsPatch returns the kustomize patch the dashboards ApplicationSet
// applies to the named object, verbatim: the string the controller renders.
func loadDashboardsPatch(t *testing.T, kind, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "dashboards.yaml"))
	if err != nil {
		t.Fatalf("read appset: %v", err)
	}
	var doc struct {
		Spec struct {
			Template struct {
				Spec struct {
					Source struct {
						Kustomize struct {
							Patches []struct {
								Target struct {
									Kind string `yaml:"kind"`
									Name string `yaml:"name"`
								} `yaml:"target"`
								Patch string `yaml:"patch"`
							} `yaml:"patches"`
						} `yaml:"kustomize"`
					} `yaml:"source"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse appset: %v", err)
	}
	for _, p := range doc.Spec.Template.Spec.Source.Kustomize.Patches {
		if p.Target.Kind == kind && p.Target.Name == name {
			return p.Patch
		}
	}
	t.Fatalf("dashboards.yaml carries no patch for %s %s", kind, name)
	return ""
}

// renderPatch renders a patch template the way ArgoCD does, from the cluster
// generator's string label and annotation maps, and returns its ops.
func renderPatch(t *testing.T, patch string, labels, annotations map[string]string) []patchOp {
	t.Helper()
	tmpl, err := template.New("patch").
		Funcs(sprig.TxtFuncMap()).
		Option("missingkey=error").
		Parse(patch)
	if err != nil {
		t.Fatalf("parse patch template: %v", err)
	}
	data := map[string]interface{}{
		"metadata": map[string]interface{}{
			"labels":      labels,
			"annotations": annotations,
		},
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		t.Fatalf("render patch template: %v", err)
	}
	var ops []patchOp
	if err := yaml.Unmarshal(buf.Bytes(), &ops); err != nil {
		t.Fatalf("rendered patch is not valid YAML: %v\n--- rendered ---\n%s", err, buf.String())
	}
	return ops
}
