// Package matchconditions runs the match conditions of this catalog's Kyverno
// policies the way the API server runs them, on the old and new objects each
// tested policy's match-conditions.yaml names.
//
// The Kyverno CLI cannot: `kyverno test` hands an update the same object as old
// and new (cmd/cli/kubectl-kyverno/processor/operation.go: "UPDATE: object and
// oldObject are both the resource"), so a condition that compares the two is
// always true in a suite row, and a copy of the policy without the comparison
// passes every row. Kyverno registers a ValidatingPolicy's match conditions on
// the policy's own webhook, and the API server evaluates them before it decides
// whether to call Kyverno at all. So each condition here is compiled as the API
// server compiles one in a webhook configuration being written
// (environment.NewExpressions), and each case runs through the matcher it builds
// for every request (matchconditions.NewMatcher over NewConditionCompiler, with
// environment.StoredExpressions and the authorizer declared), at the
// k8s.io/apiserver release go.mod pins. The request is the one that matcher
// builds itself, with CreateAdmissionRequest, from admission attributes.
//
// A case says whether the API server calls Kyverno, and when it does not, what
// skips the call: the policy's object selector, matched as the API server matches
// a webhook's (predicates/object), or the first condition that was false. When it
// does, a case can say what the policy's refusal says, and the policy's
// validation is held to refusing the request in those words.
//
// Of a policy that matches updates alone, these cases are the only proof: in a
// suite row its old and new objects never differ. So each of its calls has to name
// the refusal, and its matchConstraints may hold nothing that is not read here.
package matchconditions

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apiserver/pkg/admission"
	plugincel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/matchconditions"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/predicates/object"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/predicates/rules"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/cel/environment"
	"sigs.k8s.io/yaml"
)

// testsDir holds the Kyverno suites; a suite with a match-conditions.yaml beside
// its kyverno-test.yaml has its policy's conditions run here.
const testsDir = "../../policies/kyverno/tests"

// required are the suites whose conditions compare an update's old and new
// objects. Losing one of their files would leave the comparison untested while
// every remaining file still passes.
var required = []string{
	"gateway-proxy-labels",
	"tenant-kyverno-policies",
	"tenant-namespace-labels",
	"tenant-pod-service-accounts",
}

// objectSelector is what a case names in skippedBy when the policy's object
// selector, rather than one of its conditions, keeps the request from Kyverno.
const objectSelector = "objectSelector"

type caseFile struct {
	// Policy is the policy whose conditions the cases run, relative to the file.
	Policy string     `json:"policy"`
	Cases  []testCase `json:"cases"`
}

type testCase struct {
	Name      string `json:"name"`
	Operation string `json:"operation"`
	// Resource is the resource the request names, where the object's kind does
	// not say it: pods for a Binding written through pods/binding.
	Resource string `json:"resource,omitempty"`
	// Subresource is the subresource the request writes, ephemeralcontainers
	// for one adding an ephemeral container to a Pod.
	Subresource string `json:"subresource,omitempty"`
	Username    string `json:"username"`
	// Groups are the groups the user is in, where a case turns on them.
	Groups    []string       `json:"groups,omitempty"`
	Object    map[string]any `json:"object"`
	OldObject map[string]any `json:"oldObject,omitempty"`
	// Calls is whether the API server calls Kyverno: the policy's object selector
	// matches and every condition is true.
	Calls *bool `json:"calls"`
	// SkippedBy is objectSelector or the first condition that is false, when
	// Calls is false.
	SkippedBy string `json:"skippedBy,omitempty"`
	// Refusal is text the policy's refusal holds, when Calls is true.
	Refusal string `json:"refusal,omitempty"`
}

type policyFile struct {
	Metadata struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec struct {
		FailurePolicy    *admissionregistrationv1.FailurePolicyType `json:"failurePolicy"`
		MatchConstraints matchConstraints                           `json:"matchConstraints"`
		MatchConditions  []admissionregistrationv1.MatchCondition   `json:"matchConditions"`
		Validations      []admissionregistrationv1.Validation       `json:"validations"`
	} `json:"spec"`
}

// matchConstraints are what a policy says of the requests Kyverno's webhook for it
// is sent at all, as far as a case is run through them.
type matchConstraints struct {
	ObjectSelector *metav1.LabelSelector                        `json:"objectSelector"`
	ResourceRules  []admissionregistrationv1.RuleWithOperations `json:"resourceRules"`
	// unread names a field the policy sets beyond these, a namespaceSelector or a
	// rule's resourceNames, whose part in the match no case shows.
	unread error
}

// UnmarshalJSON reads the fields above, and again strictly for one beyond them.
func (m *matchConstraints) UnmarshalJSON(raw []byte) error {
	type fields matchConstraints
	if err := json.Unmarshal(raw, (*fields)(m)); err != nil {
		return err
	}
	strict := json.NewDecoder(bytes.NewReader(raw))
	strict.DisallowUnknownFields()
	m.unread = strict.Decode(new(fields))
	return nil
}

// GetParsedObjectSelector gives the API server's matcher the policy's object
// selector. A policy without one selects every object.
func (p policyFile) GetParsedObjectSelector() (labels.Selector, error) {
	if p.Spec.MatchConstraints.ObjectSelector == nil {
		return labels.Everything(), nil
	}
	return metav1.LabelSelectorAsSelector(p.Spec.MatchConstraints.ObjectSelector)
}

// matchesUpdatesAlone says whether every one of the policy's rules matches
// updates and nothing else.
func (p policyFile) matchesUpdatesAlone() bool {
	for _, r := range p.Spec.MatchConstraints.ResourceRules {
		if len(r.Operations) != 1 || r.Operations[0] != admissionregistrationv1.Update {
			return false
		}
	}
	return len(p.Spec.MatchConstraints.ResourceRules) > 0
}

// routes says whether one of the policy's rules sends the request to the webhook,
// by the matcher the API server reads a webhook's rules with.
func (p policyFile) routes(attrs admission.Attributes) bool {
	for _, r := range p.Spec.MatchConstraints.ResourceRules {
		if (&rules.Matcher{Rule: r, Attr: attrs}).Matches() {
			return true
		}
	}
	return false
}

// caseFiles are the match-conditions.yaml files beside the Kyverno suites.
func caseFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(testsDir, "*", "match-conditions.yaml"))
	if err != nil {
		t.Fatalf("glob the case files: %v", err)
	}
	sort.Strings(files)
	return files
}

func TestCaseCorpusIsIntact(t *testing.T) {
	files := caseFiles(t)
	if len(files) < len(required) {
		t.Fatalf("found %d match-conditions.yaml under %s, fewer than the %d suites "+
			"this test requires", len(files), testsDir, len(required))
	}
	for _, suite := range required {
		path := filepath.Join(testsDir, suite, "match-conditions.yaml")
		info, err := os.Stat(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		if info.Size() == 0 {
			t.Errorf("%s is empty: it loads and asserts nothing", path)
		}
	}
}

func TestMatchConditions(t *testing.T) {
	files := caseFiles(t)
	if len(files) == 0 {
		t.Fatalf("no match-conditions.yaml under %s, so nothing was evaluated", testsDir)
	}
	for _, file := range files {
		t.Run(filepath.Base(filepath.Dir(file)), func(t *testing.T) {
			var cf caseFile
			readStrict(t, file, &cf)
			if cf.Policy == "" {
				t.Fatalf("%s names no policy", file)
			}
			var p policyFile
			readYAML(t, filepath.Join(filepath.Dir(file), cf.Policy), &p)
			if len(p.Spec.MatchConditions) == 0 {
				t.Fatalf("%s has no match conditions to run", cf.Policy)
			}
			matcher := compile(t, p)
			for _, problem := range problems(cf, p) {
				t.Errorf("%s: %s", file, problem)
			}
			if t.Failed() {
				t.FailNow()
			}
			for _, c := range cf.Cases {
				t.Run(c.Name, func(t *testing.T) { run(t, matcher, p, c) })
			}
		})
	}
}

// compile holds every condition to the compiler the API server applies when a
// webhook configuration carrying it is written, then builds the matcher the
// API server runs for each request.
func compile(t *testing.T, p policyFile) matchconditions.Matcher {
	t.Helper()
	env := environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())
	declarations := plugincel.OptionalVariableDeclarations{HasParams: false, HasAuthorizer: true}
	accessors := make([]plugincel.ExpressionAccessor, 0, len(p.Spec.MatchConditions))
	for _, mc := range p.Spec.MatchConditions {
		condition := matchconditions.MatchCondition(mc)
		result := plugincel.NewCompiler(env).CompileCELExpression(&condition, declarations, environment.NewExpressions)
		if result.Error != nil {
			t.Errorf("%s: condition %s does not compile where the API server compiles a webhook's: %v",
				p.Metadata.Name, mc.Name, result.Error)
		}
		accessors = append(accessors, &condition)
	}
	if t.Failed() {
		t.FailNow()
	}
	filter := plugincel.NewConditionCompiler(env).CompileCondition(accessors, declarations, environment.StoredExpressions)
	return matchconditions.NewMatcher(filter, p.Spec.FailurePolicy, "webhook", "validating", p.Metadata.Name)
}

// refusal is the policy with its validation where its conditions were, for the
// same compiler and matcher: "refused" is true when the validation is false, and
// "says" when the message holds the text. problems leaves only a policy with one
// validation and a messageExpression to reach it.
func refusal(p policyFile, text string) policyFile {
	validation := p.Spec.Validations[0]
	p.Spec.MatchConditions = []admissionregistrationv1.MatchCondition{
		{Name: "refused", Expression: "!(" + validation.Expression + ")"},
		{Name: "says", Expression: "(" + validation.MessageExpression + ").contains(" + strconv.Quote(text) + ")"},
	}
	return p
}

// problems are the ways a case file could pass without deciding anything: a
// case with no name or no verdict, a skip that names no condition or one the
// policy lacks, a call that names one, a refusal on a skip or of a policy whose
// refusal is not one messageExpression's, a call of a policy on updates alone that
// says nothing of the refusal, such a policy with a constraint no case is run
// through, or cases that never call Kyverno or never skip it, which a condition
// always true or always false would pass.
func problems(cf caseFile, p policyFile) []string {
	names := map[string]bool{objectSelector: p.Spec.MatchConstraints.ObjectSelector != nil}
	for _, mc := range p.Spec.MatchConditions {
		names[mc.Name] = true
	}
	var found []string
	if unread := p.Spec.MatchConstraints.unread; unread != nil && p.matchesUpdatesAlone() {
		found = append(found, fmt.Sprintf("%s matches updates alone, by a matchConstraints field no case is run through: %v",
			p.Metadata.Name, unread))
	}
	var calls, skips int
	for _, c := range cf.Cases {
		switch {
		case c.Name == "":
			found = append(found, "a case has no name")
		case c.Calls == nil:
			found = append(found, fmt.Sprintf("%q says nothing of whether Kyverno is called", c.Name))
		case *c.Calls && c.SkippedBy != "":
			found = append(found, fmt.Sprintf("%q calls Kyverno and names a condition that skips it", c.Name))
		case !*c.Calls && !names[c.SkippedBy]:
			found = append(found, fmt.Sprintf("%q skips Kyverno on %q, which is no condition of %s",
				c.Name, c.SkippedBy, p.Metadata.Name))
		case !*c.Calls && c.Refusal != "":
			found = append(found, fmt.Sprintf("%q names a refusal and never calls Kyverno", c.Name))
		case c.Refusal != "" && (len(p.Spec.Validations) != 1 || p.Spec.Validations[0].MessageExpression == ""):
			found = append(found, fmt.Sprintf("%q names a refusal, and %s has not one validation with a messageExpression to read it off",
				c.Name, p.Metadata.Name))
		case *c.Calls && c.Refusal == "" && p.matchesUpdatesAlone():
			found = append(found, fmt.Sprintf("%q says nothing of the refusal, and %s matches updates alone: "+
				"a suite row's old and new objects never differ", c.Name, p.Metadata.Name))
		case *c.Calls:
			calls++
		default:
			skips++
		}
	}
	if calls == 0 || skips == 0 {
		found = append(found, fmt.Sprintf("%d case(s) call Kyverno and %d skip it; a file needs both, "+
			"or a condition that is always true or always false passes it", calls, skips))
	}
	return found
}

// run evaluates one case through the policy's selector and the matcher, compares
// the verdict, and holds the policy to the refusal the case names.
func run(t *testing.T, matcher matchconditions.Matcher, p policyFile, c testCase) {
	t.Helper()
	attrs, err := attributes(c)
	if err != nil {
		t.Fatal(err)
	}
	// A request the rules never send is decided before any condition is read,
	// so a case outside them proves nothing about the conditions.
	if !p.routes(attrs) {
		t.Fatalf("the policy's resourceRules do not send %s %s/%s to Kyverno",
			attrs.GetOperation(), attrs.GetResource().Resource, attrs.GetSubresource())
	}
	called, selectorError := (&object.Matcher{}).MatchObjectSelector(p, attrs)
	if selectorError != nil {
		t.Fatalf("the object selector did not evaluate: %v", selectorError)
	}
	skippedBy := objectSelector
	if called {
		result := matcher.Match(context.Background(), attrs, nil, nil)
		if result.Error != nil {
			t.Fatalf("the conditions did not evaluate: %v", result.Error)
		}
		called, skippedBy = result.Matches, result.FailedConditionName
	}
	if called != *c.Calls {
		t.Fatalf("Kyverno called: %t, want %t (skipped by %q)", called, *c.Calls, skippedBy)
	}
	if !called && skippedBy != c.SkippedBy {
		t.Fatalf("skipped by %q, want %q", skippedBy, c.SkippedBy)
	}
	if c.Refusal == "" {
		return
	}
	result := compile(t, refusal(p, c.Refusal)).Match(context.Background(), attrs, nil, nil)
	if result.Error != nil {
		t.Fatalf("the validation did not evaluate: %v", result.Error)
	}
	if !result.Matches {
		t.Fatalf("the refusal's %q does not hold: want a refusal holding %q", result.FailedConditionName, c.Refusal)
	}
}

// attributes builds the admission attributes the API server hands a webhook's
// matcher for the case's request.
func attributes(c testCase) (*admission.VersionedAttributes, error) {
	if c.Object == nil {
		return nil, fmt.Errorf("the case has no object")
	}
	if c.Username == "" {
		return nil, fmt.Errorf("the case names no user")
	}
	object := &unstructured.Unstructured{Object: c.Object}
	var oldObject runtime.Object
	operation := admission.Operation(strings.ToUpper(c.Operation))
	switch operation {
	case admission.Create:
		if c.OldObject != nil {
			return nil, fmt.Errorf("a create has no old object")
		}
	case admission.Update:
		if c.OldObject == nil {
			return nil, fmt.Errorf("an update needs the old object")
		}
		oldObject = &unstructured.Unstructured{Object: c.OldObject}
	default:
		return nil, fmt.Errorf("operation %q is neither CREATE nor UPDATE", c.Operation)
	}
	gvk := object.GroupVersionKind()
	if gvk.Kind == "" || gvk.Version == "" {
		return nil, fmt.Errorf("the object carries no apiVersion and kind")
	}
	gvr, _ := meta.UnsafeGuessKindToResource(gvk)
	if c.Resource != "" {
		gvr.Resource = c.Resource
	}
	record := admission.NewAttributesRecord(object, oldObject, gvk, object.GetNamespace(), object.GetName(),
		gvr, c.Subresource, operation, nil, false, &user.DefaultInfo{Name: c.Username, Groups: c.Groups})
	// The objects already carry the kind the request names, so the API server's
	// conversion hands them through unchanged and needs no type registered.
	return admission.NewVersionedAttributes(record, gvk, admission.NewObjectInterfacesFromScheme(runtime.NewScheme()))
}

func readStrict(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := yaml.UnmarshalStrict(raw, into); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}

func readYAML(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := yaml.Unmarshal(raw, into); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}
