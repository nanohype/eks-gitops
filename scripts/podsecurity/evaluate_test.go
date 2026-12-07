package main

import (
	"encoding/json"
	"os"
	"runtime/debug"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/pod-security-admission/policy"
)

// A pod spec that mounts a host path: refused at baseline, admitted at
// privileged.
const hostPathSpec = `{"containers":[{"name":"agent","image":"agent"}],
  "volumes":[{"name":"varlogpods","hostPath":{"path":"/var/log/pods"}}]}`

// A pod spec that meets restricted in every check but seccomp, which restricted
// requires from v1.19 on.
const noSeccompSpec = `{"securityContext":{"runAsNonRoot":true},
  "containers":[{"name":"app","image":"app","securityContext":{
    "allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]}}}]}`

func newEvaluator(t *testing.T) policy.Evaluator {
	t.Helper()
	e, err := policy.NewEvaluator(policy.DefaultChecks(), nil)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func judge(t *testing.T, level, version, object string) (bool, string, error) {
	t.Helper()
	return evaluateOne(newEvaluator(t), subject{Level: level, Version: version, Object: json.RawMessage(object)})
}

// hostPathObjects is an object of every kind the admission plugin reads a pod
// template from, written by hand, each with that template mounting a host
// path.
func hostPathObjects() map[kindRef]string {
	tmpl := `{"metadata":{"labels":{"app":"a"}},"spec":` + hostPathSpec + `}`
	return map[kindRef]string{
		{"v1", "Pod"}:                   `{"apiVersion":"v1","kind":"Pod","spec":` + hostPathSpec + `}`,
		{"v1", "PodTemplate"}:           `{"apiVersion":"v1","kind":"PodTemplate","template":` + tmpl + `}`,
		{"v1", "ReplicationController"}: `{"apiVersion":"v1","kind":"ReplicationController","spec":{"template":` + tmpl + `}}`,
		{"apps/v1", "ReplicaSet"}:       `{"apiVersion":"apps/v1","kind":"ReplicaSet","spec":{"template":` + tmpl + `}}`,
		{"apps/v1", "Deployment"}:       `{"apiVersion":"apps/v1","kind":"Deployment","spec":{"template":` + tmpl + `}}`,
		{"apps/v1", "DaemonSet"}:        `{"apiVersion":"apps/v1","kind":"DaemonSet","spec":{"template":` + tmpl + `}}`,
		{"apps/v1", "StatefulSet"}:      `{"apiVersion":"apps/v1","kind":"StatefulSet","spec":{"template":` + tmpl + `}}`,
		{"batch/v1", "Job"}:             `{"apiVersion":"batch/v1","kind":"Job","spec":{"template":` + tmpl + `}}`,
		{"batch/v1", "CronJob"}:         `{"apiVersion":"batch/v1","kind":"CronJob","spec":{"jobTemplate":{"spec":{"template":` + tmpl + `}}}}`,
	}
}

// The kinds are the extractor's answer, and the hand-written objects below
// name each of them once. A version of the library that reads another kind
// fails here until an object of that kind shows its template is the one read.
func TestTheKindsAreTheOnesTheExtractorReads(t *testing.T) {
	kinds := podKinds().Kinds
	objects := hostPathObjects()
	seen := map[kindRef]bool{}
	for _, k := range kinds {
		seen[k] = true
		if _, ok := objects[k]; !ok {
			t.Errorf("the extractor reads %s %s, and no object here shows which template", k.APIVersion, k.Kind)
		}
	}
	for k := range objects {
		if !seen[k] {
			t.Errorf("%s %s is written here, and the extractor does not read it", k.APIVersion, k.Kind)
		}
	}
	// The plugin asks HasPodSpec of a request's resource before it extracts
	// anything: every kind read is one of those resources, and every one of
	// those resources is a kind read.
	resources := map[schema.GroupResource]bool{}
	for _, gr := range extractor.PodSpecResources() {
		resources[gr] = true
	}
	for _, k := range kinds {
		gv, err := schema.ParseGroupVersion(k.APIVersion)
		if err != nil {
			t.Fatal(err)
		}
		plural, _ := meta.UnsafeGuessKindToResource(gv.WithKind(k.Kind))
		if !resources[plural.GroupResource()] {
			t.Errorf("%s %s is read, and its resource %s is not one the plugin asks about", k.APIVersion, k.Kind, plural.GroupResource())
		}
	}
	if len(kinds) != len(resources) {
		t.Errorf("%d kinds read for the plugin's %d resources", len(kinds), len(resources))
	}
}

// Every kind the admission plugin reads a pod template from, with that
// template mounting a host path: each must be refused at baseline, which shows
// the template was the thing read.
func TestEveryKindIsJudgedByItsPodTemplate(t *testing.T) {
	for k, object := range hostPathObjects() {
		t.Run(k.Kind, func(t *testing.T) {
			allowed, forbidden, err := judge(t, "baseline", "v1.36", object)
			if err != nil {
				t.Fatal(err)
			}
			if allowed || forbidden != `hostPath volumes (volume "varlogpods")` {
				t.Errorf("baseline: allowed=%v forbidden=%q", allowed, forbidden)
			}
			if allowed, _, _ := judge(t, "privileged", "v1.36", object); !allowed {
				t.Error("privileged refused it")
			}
		})
	}
}

func TestAReplicationControllerWithNoTemplateIsAdmitted(t *testing.T) {
	allowed, forbidden, err := judge(t, "restricted", "v1.36", `{"apiVersion":"v1","kind":"ReplicationController","spec":{}}`)
	if err != nil || !allowed || forbidden != "" {
		t.Fatalf("allowed=%v forbidden=%q err=%v", allowed, forbidden, err)
	}
}

func TestTheVersionDecidesWhichChecksRun(t *testing.T) {
	pod := `{"apiVersion":"v1","kind":"Pod","spec":` + noSeccompSpec + `}`
	if allowed, forbidden, err := judge(t, "restricted", "v1.18", pod); err != nil || !allowed {
		t.Errorf("restricted:v1.18, before the seccomp check: allowed=%v forbidden=%q err=%v", allowed, forbidden, err)
	}
	allowed, forbidden, err := judge(t, "restricted", "v1.36", pod)
	if err != nil || allowed || !strings.HasPrefix(forbidden, "seccompProfile") {
		t.Errorf("restricted:v1.36: allowed=%v forbidden=%q err=%v", allowed, forbidden, err)
	}
}

func TestTheAPIServersWordingComesBack(t *testing.T) {
	_, forbidden, err := judge(t, "restricted", "v1.36", `{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"c","image":"i"}]}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range []string{
		`allowPrivilegeEscalation != false (container "c" must set securityContext.allowPrivilegeEscalation=false)`,
		`runAsNonRoot != true (pod or container "c" must set securityContext.runAsNonRoot=true)`,
	} {
		if !strings.Contains(forbidden, part) {
			t.Errorf("%q does not contain %q", forbidden, part)
		}
	}
}

func TestWhatCannotBeJudgedIsAnError(t *testing.T) {
	for name, s := range map[string]subject{
		"an unknown level":    {Level: "strict", Version: "v1.36", Object: json.RawMessage(`{"apiVersion":"v1","kind":"Pod"}`)},
		"an unparsed version": {Level: "baseline", Version: "1.36", Object: json.RawMessage(`{"apiVersion":"v1","kind":"Pod"}`)},
		"a kind with no pods": {Level: "baseline", Version: "v1.36", Object: json.RawMessage(`{"apiVersion":"v1","kind":"Service"}`)},
		"an object not JSON":  {Level: "baseline", Version: "v1.36", Object: json.RawMessage(`[1]`)},
		"a malformed Pod":     {Level: "baseline", Version: "v1.36", Object: json.RawMessage(`{"apiVersion":"v1","kind":"Pod","spec":[]}`)},
		"a malformed CronJob": {Level: "baseline", Version: "v1.36", Object: json.RawMessage(`{"apiVersion":"batch/v1","kind":"CronJob","spec":7}`)},
		"a Deployment of v1":  {Level: "baseline", Version: "v1.36", Object: json.RawMessage(`{"apiVersion":"v1","kind":"Deployment"}`)},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := evaluateOne(newEvaluator(t), s); err == nil {
				t.Fatal("judged it")
			}
		})
	}
}

// Each kind the extractor reads refuses a body of the wrong shape, rather than
// judging a zero template.
func TestEveryKindRefusesAMalformedBody(t *testing.T) {
	kinds := podKinds().Kinds
	if len(kinds) == 0 {
		t.Fatal("the extractor reads no kind, so nothing was checked")
	}
	for _, k := range kinds {
		gv := `"apiVersion":"` + k.APIVersion + `","kind":"` + k.Kind + `"`
		if _, _, err := podSpecOf(json.RawMessage(`{` + gv + `,"metadata":"not an object"}`)); err == nil {
			t.Errorf("{%s} with a string for metadata decoded", gv)
		}
	}
}

func TestEverySubjectIsAnswered(t *testing.T) {
	resp, err := evaluateAll(evaluateRequest{Subjects: []subject{
		{ID: "agent", Level: "baseline", Version: "v1.36", Object: json.RawMessage(`{"apiVersion":"v1","kind":"Pod","spec":` + hostPathSpec + `}`)},
		{ID: "broken", Level: "nope", Version: "v1.36", Object: json.RawMessage(`{}`)},
		{ID: "agent-privileged", Level: "privileged", Version: "v1.36", Object: json.RawMessage(`{"apiVersion":"v1","kind":"Pod","spec":` + hostPathSpec + `}`)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Results) != 3 {
		t.Fatalf("%d results for 3 subjects", len(resp.Results))
	}
	if r := resp.Results[0]; r.ID != "agent" || r.Allowed || r.Forbidden == "" || r.Error != "" {
		t.Errorf("agent: %+v", r)
	}
	if r := resp.Results[1]; r.ID != "broken" || r.Allowed || r.Error == "" {
		t.Errorf("broken: %+v", r)
	}
	if r := resp.Results[2]; r.ID != "agent-privileged" || !r.Allowed || r.Error != "" {
		t.Errorf("agent-privileged: %+v", r)
	}
}

// The response names the library that answered, and it is the one go.mod pins.
func TestTheLibraryVersionIsTheOneGoModPins(t *testing.T) {
	gomod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	got := libraryVersion()
	if got == "unknown" || !strings.Contains(string(gomod), libraryModule+" "+got+"\n") {
		t.Fatalf("libraryVersion() = %q, which go.mod does not require", got)
	}
}

func TestAModuleVersionIsReadFromTheBuild(t *testing.T) {
	for name, tc := range map[string]struct {
		info *debug.BuildInfo
		ok   bool
		want string
	}{
		"no build information": {nil, false, "unknown"},
		"the module, required": {&debug.BuildInfo{Deps: []*debug.Module{
			{Path: "k8s.io/api", Version: "v0.36.7"},
			{Path: libraryModule, Version: "v0.36.7"},
		}}, true, "v0.36.7"},
		"the module, replaced": {&debug.BuildInfo{Deps: []*debug.Module{
			{Path: libraryModule, Version: "v0.36.7", Replace: &debug.Module{Path: "example.com/fork", Version: "v0.36.8"}},
		}}, true, "v0.36.8"},
		"not linked": {&debug.BuildInfo{Deps: []*debug.Module{{Path: "k8s.io/api", Version: "v0.36.7"}}}, true, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := moduleVersion(tc.info, tc.ok); got != tc.want {
				t.Fatalf("moduleVersion = %q, want %q", got, tc.want)
			}
		})
	}
}
