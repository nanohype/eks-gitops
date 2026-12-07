package main

import (
	"encoding/json"
	"os"
	"runtime/debug"
	"strings"
	"testing"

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

// Every kind the admission plugin reads a pod template from, with that
// template mounting a host path: each must be refused at baseline, which shows
// the template was the thing read.
func TestEveryKindIsJudgedByItsPodTemplate(t *testing.T) {
	tmpl := `{"metadata":{"labels":{"app":"a"}},"spec":` + hostPathSpec + `}`
	for kind, object := range map[string]string{
		"Pod":                   `{"apiVersion":"v1","kind":"Pod","spec":` + hostPathSpec + `}`,
		"PodTemplate":           `{"apiVersion":"v1","kind":"PodTemplate","template":` + tmpl + `}`,
		"ReplicationController": `{"apiVersion":"v1","kind":"ReplicationController","spec":{"template":` + tmpl + `}}`,
		"ReplicaSet":            `{"apiVersion":"apps/v1","kind":"ReplicaSet","spec":{"template":` + tmpl + `}}`,
		"Deployment":            `{"apiVersion":"apps/v1","kind":"Deployment","spec":{"template":` + tmpl + `}}`,
		"DaemonSet":             `{"apiVersion":"apps/v1","kind":"DaemonSet","spec":{"template":` + tmpl + `}}`,
		"StatefulSet":           `{"apiVersion":"apps/v1","kind":"StatefulSet","spec":{"template":` + tmpl + `}}`,
		"Job":                   `{"apiVersion":"batch/v1","kind":"Job","spec":{"template":` + tmpl + `}}`,
		"CronJob":               `{"apiVersion":"batch/v1","kind":"CronJob","spec":{"jobTemplate":{"spec":{"template":` + tmpl + `}}}}`,
	} {
		t.Run(kind, func(t *testing.T) {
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

// Each kind the extractor decodes refuses a body of the wrong shape, rather
// than judging a zero template.
func TestEveryKindRefusesAMalformedBody(t *testing.T) {
	for _, gv := range []string{
		`"apiVersion":"v1","kind":"Pod"`,
		`"apiVersion":"v1","kind":"PodTemplate"`,
		`"apiVersion":"v1","kind":"ReplicationController"`,
		`"apiVersion":"apps/v1","kind":"ReplicaSet"`,
		`"apiVersion":"apps/v1","kind":"Deployment"`,
		`"apiVersion":"apps/v1","kind":"DaemonSet"`,
		`"apiVersion":"apps/v1","kind":"StatefulSet"`,
		`"apiVersion":"batch/v1","kind":"Job"`,
		`"apiVersion":"batch/v1","kind":"CronJob"`,
	} {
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
