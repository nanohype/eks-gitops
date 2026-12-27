package rendertest

import (
	"bytes"
	"errors"
	"io"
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

type receiver struct {
	Type     string         `yaml:"type"`
	Settings map[string]any `yaml:"settings"`
}

// contactPoints reads the receivers of every contact point the base ships.
func contactPoints(t *testing.T) map[string][]receiver {
	t.Helper()
	path := filepath.Join("..", "..", "dashboards", "base", "alerting", "contact-points.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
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
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return points
		}
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		if doc.Kind == "GrafanaContactPoint" {
			points[doc.Metadata.Name] = doc.Spec.Receivers
		}
	}
}

func TestContactPointsNameTheCluster(t *testing.T) {
	labels := map[string]string{"environment": "production", "cluster_name": "alpha", "region": "us-west-2"}
	// The page has no summary of its own, so its patch heads Grafana's default
	// one. The ticket's heads the title contact-points.yaml writes.
	ticket := contactPoints(t)[ticketContactPoint]
	if len(ticket) == 0 {
		t.Fatalf("%s has no receiver", ticketContactPoint)
	}
	title, _ := ticket[0].Settings["title"].(string)
	if title == "" {
		t.Fatalf("%s sets no title, so the patch's replace has nothing to replace", ticketContactPoint)
	}
	for _, tc := range []struct {
		point, op, path, want string
	}{
		{pageContactPoint, "add", pageSummary, `alpha: {{ template "default.title" . }}`},
		{ticketContactPoint, "replace", ticketTitle, "alpha: " + title},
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

// Each patch names its contact point's first receiver, so a contact point with
// no patch, or a second receiver on one, would send without the cluster's name.
func TestContactPointPatchesReachEveryReceiver(t *testing.T) {
	points := contactPoints(t)
	types := map[string]string{pageContactPoint: "pagerduty", ticketContactPoint: "slack"}
	for point, receivers := range points {
		want, patched := types[point]
		if !patched {
			t.Errorf("no patch names the cluster on contact point %s", point)
			continue
		}
		if len(receivers) != 1 || receivers[0].Type != want {
			t.Errorf("%s's receivers are %+v, want the one %s receiver its patch names", point, receivers, want)
		}
	}
	for point := range types {
		if _, shipped := points[point]; !shipped {
			t.Errorf("contact point %s is not in the base, so its patch has nothing to target", point)
		}
	}
	if page := points[pageContactPoint]; len(page) > 0 {
		if _, set := page[0].Settings["summary"]; set {
			t.Errorf("%s already sets a summary, which the patch's add would overwrite unseen", pageContactPoint)
		}
	}
}
