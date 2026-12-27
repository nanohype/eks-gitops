package rendertest

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v4"
)

// The dashboards ApplicationSet puts the cluster's name at the head of every
// page's PagerDuty summary and every ticket's Slack title, from the cluster
// Secret's cluster_name label. An alert whose rule aggregates across its series,
// or is built on absent(), carries no `cluster` label of its own to name it by.
// The patches write Grafana's own template actions as {{ "{{" }} ... {{ "}}" }},
// so the ApplicationSet's rendering passes them through to Grafana: these tests
// render both patches the way the controller does, and hold each to the receiver
// it targets.

const (
	pageContactPoint   = "platform-page"
	ticketContactPoint = "platform-ticket"
	pageSummary        = "/spec/receivers/0/settings/summary"
	ticketTitle        = "/spec/receivers/0/settings/title"
)

func TestContactPointsNameTheCluster(t *testing.T) {
	labels := map[string]string{"environment": "production", "cluster_name": "alpha", "region": "us-west-2"}
	for _, tc := range []struct {
		point, op, path, want string
	}{
		{pageContactPoint, "add", pageSummary, `alpha: {{ template "default.title" . }}`},
		{ticketContactPoint, "replace", ticketTitle, `alpha: {{ .CommonLabels.alertname }} — {{ .CommonLabels.service }}`},
	} {
		t.Run(tc.point, func(t *testing.T) {
			ops := renderPatch(t, loadDashboardsPatch(t, "GrafanaContactPoint", tc.point), labels, map[string]string{})
			if len(ops) != 1 || ops[0].Op != tc.op || ops[0].Path != tc.path {
				t.Fatalf("the patch renders %+v, want one %s of %s", ops, tc.op, tc.path)
			}
			if ops[0].Value != tc.want {
				t.Fatalf("the patch sets %q, want %q", ops[0].Value, tc.want)
			}
		})
	}
}

func TestContactPointPatchesTargetTheReceiversTheyName(t *testing.T) {
	path := filepath.Join("..", "..", "dashboards", "base", "alerting", "contact-points.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	type receiver struct {
		Type     string         `yaml:"type"`
		Settings map[string]any `yaml:"settings"`
	}
	points := map[string][]receiver{}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	for {
		var doc struct {
			Kind     string `yaml:"kind"`
			Metadata struct {
				Name string `yaml:"name"`
			} `yaml:"metadata"`
			Spec struct {
				Receivers []receiver `yaml:"receivers"`
			} `yaml:"spec"`
		}
		if err := dec.Decode(&doc); err != nil {
			break
		}
		if doc.Kind == "GrafanaContactPoint" {
			points[doc.Metadata.Name] = doc.Spec.Receivers
		}
	}
	page, ticket := points[pageContactPoint], points[ticketContactPoint]
	if len(page) == 0 || page[0].Type != "pagerduty" {
		t.Fatalf("%s's first receiver is %+v, want the pagerduty one the summary patch names", pageContactPoint, page)
	}
	if _, set := page[0].Settings["summary"]; set {
		t.Fatalf("%s already sets a summary, which the patch's add would overwrite unseen", pageContactPoint)
	}
	if len(ticket) == 0 || ticket[0].Type != "slack" {
		t.Fatalf("%s's first receiver is %+v, want the slack one the title patch names", ticketContactPoint, ticket)
	}
	if _, set := ticket[0].Settings["title"]; !set {
		t.Fatalf("%s sets no title, so the patch's replace has nothing to replace", ticketContactPoint)
	}
}
