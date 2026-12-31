package matchconditions

import (
	"context"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apiserver/pkg/admission"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/predicates/object"
	"sigs.k8s.io/yaml"
)

// The checks above refuse a case file or a case that would pass without
// deciding anything. These hold each refusal to the input it exists for, so a
// check that stopped refusing would fail here rather than pass every file.

func verdict(calls bool) *bool { return &calls }

// rule sends the operations on the resources of the core group.
func rule(operations []admissionregistrationv1.OperationType, resources ...string) admissionregistrationv1.RuleWithOperations {
	return admissionregistrationv1.RuleWithOperations{
		Operations: operations,
		Rule:       admissionregistrationv1.Rule{APIGroups: []string{""}, APIVersions: []string{"v1"}, Resources: resources},
	}
}

var (
	updates           = []admissionregistrationv1.OperationType{admissionregistrationv1.Update}
	createsAndUpdates = []admissionregistrationv1.OperationType{admissionregistrationv1.Create, admissionregistrationv1.Update}
)

func proxyPolicy() policyFile {
	var p policyFile
	p.Metadata.Name = "restrict-gateway-proxy-labels"
	p.Spec.MatchConditions = []admissionregistrationv1.MatchCondition{
		{Name: "carries-the-proxy-labels", Expression: "true"},
		{Name: "not-ai-gateways-annotation", Expression: "true"},
	}
	return p
}

// updatesAlonePolicy matches updates alone, by the object's labels, and refuses
// whatever its conditions let through.
func updatesAlonePolicy() policyFile {
	p := proxyPolicy()
	p.Metadata.Name = "restrict-tenant-namespace-labels"
	p.Spec.MatchConstraints.ObjectSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"component": "tenant"}}
	p.Spec.MatchConstraints.ResourceRules = []admissionregistrationv1.RuleWithOperations{rule(updates, "namespaces")}
	p.Spec.Validations = []admissionregistrationv1.Validation{
		{Expression: "false", MessageExpression: "'the operator changes it; ' + request.userInfo.username + ' may not'"},
	}
	return p
}

// namespace is a Namespace whose component label is the one given, or that has
// none when it is empty.
func namespace(component string) map[string]any {
	metadata := map[string]any{"name": "tenants-alpha"}
	if component != "" {
		metadata["labels"] = map[string]any{"component": component}
	}
	return map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": metadata}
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
		{"a skip naming a selector the policy lacks", []testCase{call, {Name: "x", Calls: verdict(false), SkippedBy: objectSelector}}, "which is no condition of"},
		{"a skip naming a refusal", []testCase{call, {Name: "x", Calls: verdict(false), SkippedBy: "not-ai-gateways-annotation", Refusal: "no"}}, "names a refusal and never calls"},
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

func TestProblemsHoldAPolicyOnUpdatesAloneToItsRefusal(t *testing.T) {
	skip := testCase{Name: "a skip", Calls: verdict(false), SkippedBy: objectSelector}
	silent := testCase{Name: "a call", Calls: verdict(true)}
	refused := testCase{Name: "a call", Calls: verdict(true), Refusal: "may not"}
	got := problems(caseFile{Cases: []testCase{silent, refused, skip}}, updatesAlonePolicy())
	if len(got) != 1 || !strings.Contains(got[0], "says nothing of the refusal") {
		t.Fatalf("problems %q, want the one call that says nothing of the refusal", got)
	}
	if got := problems(caseFile{Cases: []testCase{refused, skip}}, updatesAlonePolicy()); len(got) != 0 {
		t.Fatalf("a call that names the refusal: problems %q, want none", got)
	}
	silentPolicy, two := updatesAlonePolicy(), updatesAlonePolicy()
	silentPolicy.Spec.Validations = []admissionregistrationv1.Validation{{Expression: "false", Message: "u may not"}}
	two.Spec.Validations = append(two.Spec.Validations, two.Spec.Validations[0])
	for name, p := range map[string]policyFile{"no messageExpression": silentPolicy, "two validations": two} {
		if got := problems(caseFile{Cases: []testCase{refused, skip}}, p); len(got) == 0 || !strings.Contains(got[0], "has not one validation with a messageExpression") {
			t.Fatalf("a refusal of a policy with %s: problems %q", name, got)
		}
	}
	creates := updatesAlonePolicy()
	creates.Spec.MatchConstraints.ResourceRules[0].Operations = createsAndUpdates
	if got := problems(caseFile{Cases: []testCase{silent, skip}}, creates); len(got) != 0 {
		t.Fatalf("a policy whose suite can show a create refused: problems %q, want none", got)
	}
}

func TestProblemsNameAConstraintNoCaseIsRunThrough(t *testing.T) {
	skip := testCase{Name: "a skip", Calls: verdict(false), SkippedBy: "a-tenants-namespace"}
	refused := testCase{Name: "a call", Calls: verdict(true), Refusal: "may not"}
	const written = `
metadata: {name: restrict-tenant-namespace-labels}
spec:
  matchConstraints:
    objectSelector: {matchLabels: {component: tenant}}
    resourceRules:
      - {apiGroups: [""], apiVersions: [v1], operations: [UPDATE], resources: [namespaces]}
  matchConditions: [{name: a-tenants-namespace, expression: "true"}]
  validations: [{expression: "false", messageExpression: "'may not'"}]
`
	for _, tc := range []struct {
		name, from, to, want string
	}{
		{"as it is", "", "", ""},
		{"a namespaceSelector", "    objectSelector:", "    namespaceSelector: {}\n    objectSelector:", `"namespaceSelector"`},
		{"rules it leaves out", "    objectSelector:", "    excludeResourceRules: []\n    objectSelector:", `"excludeResourceRules"`},
		{"the names a rule is for", "resources: [namespaces]", "resources: [namespaces], resourceNames: [a]", `"resourceNames"`},
		{"a namespaceSelector on creates too", "operations: [UPDATE], resources: [namespaces]}",
			"operations: [CREATE, UPDATE], resources: [namespaces]}\n    namespaceSelector: {}", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := strings.Replace(written, tc.from, tc.to, 1)
			if tc.from != "" && text == written {
				t.Fatalf("%q is not in the policy", tc.from)
			}
			var p policyFile
			if err := yaml.Unmarshal([]byte(text), &p); err != nil {
				t.Fatalf("parse the policy: %v", err)
			}
			if len(p.Spec.MatchConstraints.ResourceRules) != 1 || p.Spec.MatchConstraints.ObjectSelector == nil {
				t.Fatalf("read %+v, want the selector and one rule", p.Spec.MatchConstraints)
			}
			got := problems(caseFile{Cases: []testCase{refused, skip}}, p)
			if tc.want == "" {
				if len(got) != 0 {
					t.Fatalf("problems %q, want none", got)
				}
				return
			}
			if len(got) != 1 || !strings.Contains(got[0], "no case is run through") || !strings.Contains(got[0], tc.want) {
				t.Fatalf("problems %q, want one naming %s", got, tc.want)
			}
		})
	}
	var p policyFile
	if err := yaml.Unmarshal([]byte("spec: {matchConstraints: {resourceRules: none}}"), &p); err == nil {
		t.Fatal("resourceRules that are no list were read")
	}
}

func TestRefusalHoldsAPolicyToItsValidationAndItsWords(t *testing.T) {
	attrs, err := attributes(testCase{Operation: "UPDATE", Username: "u", Object: namespace(""), OldObject: namespace("tenant")})
	if err != nil {
		t.Fatalf("a well formed update: %v", err)
	}
	admits := updatesAlonePolicy()
	admits.Spec.Validations[0].Expression = "true"
	for _, tc := range []struct {
		name  string
		p     policyFile
		says  string
		fails string
	}{
		{"refused in those words", updatesAlonePolicy(), "changes it; u may not", ""},
		{"refused in others", updatesAlonePolicy(), `the "operator" may not`, "says"},
		{"admitted", admits, "u may not", "refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := compile(t, refusal(tc.p, tc.says)).Match(context.Background(), attrs, nil, nil)
			if got.Error != nil {
				t.Fatalf("the validation did not evaluate: %v", got.Error)
			}
			if got.Matches != (tc.fails == "") || got.FailedConditionName != tc.fails {
				t.Fatalf("holds: %t, failed on %q, want failed on %q", got.Matches, got.FailedConditionName, tc.fails)
			}
		})
	}
}

func TestAnObjectSelectorReadsAnUpdatesOldAndNewObjects(t *testing.T) {
	for _, tc := range []struct {
		name     string
		p        policyFile
		old, new string
		want     bool
	}{
		{"the label comes off", updatesAlonePolicy(), "tenant", "", true},
		{"the label goes on", updatesAlonePolicy(), "", "tenant", true},
		{"neither carries it", updatesAlonePolicy(), "web", "", false},
		{"a policy with no selector", proxyPolicy(), "", "", true},
	} {
		attrs, err := attributes(testCase{Operation: "UPDATE", Username: "u", Object: namespace(tc.new), OldObject: namespace(tc.old)})
		if err != nil {
			t.Fatalf("%s: a well formed update: %v", tc.name, err)
		}
		got, selectorError := (&object.Matcher{}).MatchObjectSelector(tc.p, attrs)
		if selectorError != nil {
			t.Fatalf("%s: %v", tc.name, selectorError)
		}
		if got != tc.want {
			t.Errorf("%s: selected %t, want %t", tc.name, got, tc.want)
		}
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
	attrs, err := attributes(testCase{Operation: "update", Username: "u", Groups: []string{"g"}, Object: pod, OldObject: pod})
	if err != nil {
		t.Fatalf("a well formed update: %v", err)
	}
	if got := attrs.GetResource().Resource; got != "pods" {
		t.Fatalf("the request names resource %q, want pods", got)
	}
	if got := attrs.GetUserInfo().GetName(); got != "u" {
		t.Fatalf("the request names user %q, want u", got)
	}
	if got := attrs.GetUserInfo().GetGroups(); len(got) != 1 || got[0] != "g" {
		t.Fatalf("the request names groups %q, want g alone", got)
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
	namespacedAlone := rule(updates, "namespaces")
	namespacedAlone.Scope = new(admissionregistrationv1.ScopeType)
	*namespacedAlone.Scope = admissionregistrationv1.NamespacedScope
	named := []admissionregistrationv1.RuleWithOperations{rule(createsAndUpdates, "pods"), rule(updates, "pods/ephemeralcontainers")}
	every := []admissionregistrationv1.RuleWithOperations{rule(updates, "*")}
	pods := schema.GroupVersionResource{Version: "v1", Resource: "pods"}
	namespaces := schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}
	for _, tc := range []struct {
		name        string
		rules       []admissionregistrationv1.RuleWithOperations
		gvr         schema.GroupVersionResource
		subresource string
		operation   admission.Operation
		want        bool
	}{
		{"a pod created", named, pods, "", admission.Create, true},
		{"an ephemeral container added", named, pods, "ephemeralcontainers", admission.Update, true},
		{"a pod's status written", named, pods, "status", admission.Update, false},
		{"a pod deleted", named, pods, "", admission.Delete, false},
		{"a deployment created", named, schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, "", admission.Create, false},
		{"any resource changed", every, namespaces, "", admission.Update, true},
		{"any resource's status written", every, namespaces, "status", admission.Update, false},
		{"a namespace changed, by a rule on namespaced objects", []admissionregistrationv1.RuleWithOperations{namespacedAlone}, namespaces, "", admission.Update, false},
	} {
		var p policyFile
		p.Spec.MatchConstraints.ResourceRules = tc.rules
		attrs := admission.NewAttributesRecord(nil, nil, schema.GroupVersionKind{}, "", "", tc.gvr, tc.subresource, tc.operation, nil, false, nil)
		if got := p.routes(attrs); got != tc.want {
			t.Errorf("%s: routed %t, want %t", tc.name, got, tc.want)
		}
	}
}
