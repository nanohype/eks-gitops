package matchconditions

import (
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// The checks above refuse a case file or a case that would pass without
// deciding anything. These hold each refusal to the input it exists for, so a
// check that stopped refusing would fail here rather than pass every file.

func verdict(calls bool) *bool { return &calls }

func proxyPolicy() policyFile {
	var p policyFile
	p.Metadata.Name = "restrict-gateway-proxy-labels"
	p.Spec.MatchConditions = []admissionregistrationv1.MatchCondition{
		{Name: "carries-the-proxy-labels", Expression: "true"},
		{Name: "not-ai-gateways-annotation", Expression: "true"},
	}
	return p
}

func TestProblemsRefuseAFileThatDecidesNothing(t *testing.T) {
	call := testCase{Name: "a call", Calls: verdict(true)}
	skip := testCase{Name: "a skip", Calls: verdict(false), SkippedBy: "not-ai-gateways-annotation"}
	for _, tc := range []struct {
		name  string
		cases []testCase
		want  string
	}{
		{"a case with no name", []testCase{call, skip, {Calls: verdict(true)}}, "has no name"},
		{"a case with no verdict", []testCase{call, skip, {Name: "x"}}, "says nothing of whether"},
		{"a call naming a skip", []testCase{call, skip, {Name: "x", Calls: verdict(true), SkippedBy: "carries-the-proxy-labels"}}, "names a condition that skips it"},
		{"a skip naming no condition", []testCase{call, {Name: "x", Calls: verdict(false)}}, "which is no condition of"},
		{"a skip naming another policy's condition", []testCase{call, {Name: "x", Calls: verdict(false), SkippedBy: "names-another-account"}}, "which is no condition of"},
		{"calls alone", []testCase{call, call}, "2 case(s) call Kyverno and 0 skip it"},
		{"skips alone", []testCase{skip}, "0 case(s) call Kyverno and 1 skip it"},
		{"no cases", nil, "0 case(s) call Kyverno and 0 skip it"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := problems(caseFile{Cases: tc.cases}, proxyPolicy())
			if !strings.Contains(strings.Join(got, "\n"), tc.want) {
				t.Fatalf("problems %q, want one naming %q", got, tc.want)
			}
		})
	}
	if got := problems(caseFile{Cases: []testCase{call, skip}}, proxyPolicy()); len(got) != 0 {
		t.Fatalf("a call and a skip, each well formed: problems %q, want none", got)
	}
}

func TestAttributesRefuseARequestTheAPIServerWouldNotMake(t *testing.T) {
	pod := map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "p", "namespace": "n"}}
	for _, tc := range []struct {
		name string
		c    testCase
		want string
	}{
		{"no object", testCase{Operation: "UPDATE", Username: "u"}, "has no object"},
		{"no user", testCase{Operation: "CREATE", Object: pod}, "names no user"},
		{"a create with an old object", testCase{Operation: "CREATE", Username: "u", Object: pod, OldObject: pod}, "a create has no old object"},
		{"an update without one", testCase{Operation: "UPDATE", Username: "u", Object: pod}, "needs the old object"},
		{"another operation", testCase{Operation: "DELETE", Username: "u", Object: pod}, "neither CREATE nor UPDATE"},
		{"an object with no kind", testCase{Operation: "CREATE", Username: "u", Object: map[string]any{"metadata": map[string]any{"name": "p"}}}, "no apiVersion and kind"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := attributes(tc.c)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want one naming %q", err, tc.want)
			}
		})
	}
	attrs, err := attributes(testCase{Operation: "update", Username: "u", Object: pod, OldObject: pod})
	if err != nil {
		t.Fatalf("a well formed update: %v", err)
	}
	if got := attrs.GetResource().Resource; got != "pods" {
		t.Fatalf("the request names resource %q, want pods", got)
	}
	if got := attrs.GetUserInfo().GetName(); got != "u" {
		t.Fatalf("the request names user %q, want u", got)
	}
}

func TestAttributesNameTheResourceARequestIsSentTo(t *testing.T) {
	binding := map[string]any{"apiVersion": "v1", "kind": "Binding", "metadata": map[string]any{"name": "p", "namespace": "n"}}
	for _, tc := range []struct {
		name string
		c    testCase
		want string
	}{
		{"read off the object's kind", testCase{Operation: "CREATE", Username: "u", Object: binding}, "bindings/"},
		{"named by the case", testCase{Operation: "CREATE", Username: "u", Object: binding, Resource: "pods", Subresource: "binding"}, "pods/binding"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs, err := attributes(tc.c)
			if err != nil {
				t.Fatalf("a well formed create: %v", err)
			}
			if got := attrs.GetResource().Resource + "/" + attrs.GetSubresource(); got != tc.want {
				t.Fatalf("the request is sent to %q, want %q", got, tc.want)
			}
			if got := attrs.GetKind().Kind; got != "Binding" {
				t.Fatalf("the request carries a %q, want a Binding", got)
			}
		})
	}
}

func TestRoutesMatchAPolicysRulesAsTheAPIServerMatchesAWebhooks(t *testing.T) {
	rules := []resourceRule{
		{APIGroups: []string{""}, APIVersions: []string{"v1"}, Operations: []string{"CREATE", "UPDATE"}, Resources: []string{"pods"}},
		{APIGroups: []string{""}, APIVersions: []string{"v1"}, Operations: []string{"UPDATE"}, Resources: []string{"pods/ephemeralcontainers"}},
	}
	pods := schema.GroupVersionResource{Version: "v1", Resource: "pods"}
	for _, tc := range []struct {
		name        string
		gvr         schema.GroupVersionResource
		subresource string
		operation   string
		want        bool
	}{
		{"a pod created", pods, "", "CREATE", true},
		{"an ephemeral container added", pods, "ephemeralcontainers", "UPDATE", true},
		{"a pod's status written", pods, "status", "UPDATE", false},
		{"a pod deleted", pods, "", "DELETE", false},
		{"a deployment created", schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, "", "CREATE", false},
	} {
		if got := routes(rules, tc.gvr, tc.subresource, tc.operation); got != tc.want {
			t.Errorf("%s: routed %t, want %t", tc.name, got, tc.want)
		}
	}
}
