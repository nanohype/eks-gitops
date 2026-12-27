package rendertest

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"go.yaml.in/yaml/v4"
)

// The dashboards ApplicationSet puts the cluster's name in the key PagerDuty
// opens an incident by. Grafana makes that key from the route's matchers and the
// group's labels, which every cluster shares, so without it two clusters sending
// through one integration key share an incident. The patch appends a matcher that
// holds for every alert to the page's route, which it names by index: these tests
// render it the way the controller does, and hold that index to the page.

const (
	routingTree  = "platform-severity-routes"
	pageMatchers = "/spec/route/routes/0/object_matchers/-"
)

func TestThePageRouteCarriesTheCluster(t *testing.T) {
	patch := loadDashboardsPatch(t, "GrafanaNotificationPolicy", routingTree)
	for _, cluster := range []string{"alpha", "beta"} {
		t.Run(cluster, func(t *testing.T) {
			labels := map[string]string{"environment": "production", "cluster_name": cluster, "region": "us-west-2"}
			ops := renderPatch(t, patch, labels, map[string]string{})
			if len(ops) != 1 || ops[0].Op != "add" || ops[0].Path != pageMatchers {
				t.Fatalf("the patch renders %+v, want one add to %s", ops, pageMatchers)
			}
			if want := []any{"incident_key", "!=", cluster}; !reflect.DeepEqual(ops[0].Value, want) {
				t.Fatalf("the patch adds the matcher %v, want %v", ops[0].Value, want)
			}
		})
	}
}

func TestTheRouteThePatchNamesIsThePage(t *testing.T) {
	path := filepath.Join("..", "..", "dashboards", "base", "alerting", "notification-policy.yaml")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var policy struct {
		Metadata struct {
			Name string `yaml:"name"`
		} `yaml:"metadata"`
		Spec struct {
			Route struct {
				Routes []struct {
					Receiver       string     `yaml:"receiver"`
					ObjectMatchers [][]string `yaml:"object_matchers"`
				} `yaml:"routes"`
			} `yaml:"route"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &policy); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if policy.Metadata.Name != routingTree {
		t.Fatalf("%s holds %q, want %q, the policy the patch targets", path, policy.Metadata.Name, routingTree)
	}
	routes := policy.Spec.Route.Routes
	if len(routes) == 0 || routes[0].Receiver != pageContactPoint {
		t.Fatalf("the first route is %+v, want the one to %s: the patch names it by index", routes, pageContactPoint)
	}
	if len(routes[0].ObjectMatchers) == 0 {
		t.Fatalf("the page's route has no object_matchers for the patch to append to")
	}
}
