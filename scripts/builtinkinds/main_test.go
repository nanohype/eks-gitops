package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"runtime/debug"
	"testing"

	"k8s.io/apimachinery/pkg/runtime"
)

func answer(t *testing.T) response {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 0 || stderr.Len() != 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	var resp response
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestTheAnswerNamesTheKindsTheAPIServerServes(t *testing.T) {
	resp := answer(t)
	named := map[kindRef]bool{}
	for _, k := range resp.Kinds {
		named[k] = true
	}
	for _, want := range []kindRef{
		{"", "ConfigMap"},
		{"apps", "Deployment"},
		{"admissionregistration.k8s.io", "ValidatingAdmissionPolicy"},
		{"apiextensions.k8s.io", "CustomResourceDefinition"},
		{"apiregistration.k8s.io", "APIService"},
	} {
		if !named[want] {
			t.Errorf("%+v is not among the %d kinds named", want, len(resp.Kinds))
		}
	}
	for _, custom := range []kindRef{
		{"cert-manager.io", "Certificate"},
		{"monitoring.coreos.com", "ServiceMonitor"},
		{"gateway.networking.k8s.io", "Gateway"},
	} {
		if named[custom] {
			t.Errorf("%+v is named, but only a CRD defines it", custom)
		}
	}
	if resp.Library == "" {
		t.Error("the answer names no library version")
	}
}

func TestEachKindIsNamedOnceInOrder(t *testing.T) {
	kinds := answer(t).Kinds
	for i := 1; i < len(kinds); i++ {
		a, b := kinds[i-1], kinds[i]
		if a.Group > b.Group || (a.Group == b.Group && a.Kind >= b.Kind) {
			t.Fatalf("%+v comes before %+v", a, b)
		}
	}
}

func TestArgumentsAreRefused(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"apps"}, &stdout, &stderr); code != cannotRun || stdout.Len() != 0 || stderr.Len() == 0 {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout.String(), stderr.String())
	}
}

func TestAGroupThatCannotRegisterAnswersNothing(t *testing.T) {
	failing := func(*runtime.Scheme) error { return errors.New("conflicting registration") }
	if kinds, err := builtinKinds([]func(*runtime.Scheme) error{failing}); err == nil {
		t.Fatalf("answered %d kinds", len(kinds))
	}
	saved := chained
	chained = []func(*runtime.Scheme) error{failing}
	t.Cleanup(func() { chained = saved })
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != cannotRun || stdout.Len() != 0 {
		t.Fatalf("exit %d, stdout %q", code, stdout.String())
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestAnAnswerThatCannotBeWrittenIsCannotRun(t *testing.T) {
	var stderr bytes.Buffer
	if code := run(nil, failingWriter{}, &stderr); code != cannotRun || stderr.Len() == 0 {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
}

func TestModuleVersion(t *testing.T) {
	for name, tc := range map[string]struct {
		info *debug.BuildInfo
		ok   bool
		want string
	}{
		"no build information": {nil, false, "unknown"},
		"linked": {&debug.BuildInfo{Deps: []*debug.Module{
			{Path: "k8s.io/api", Version: "v0.37.3"},
			{Path: libraryModule, Version: "v0.37.3"},
		}}, true, "v0.37.3"},
		"replaced": {&debug.BuildInfo{Deps: []*debug.Module{
			{Path: libraryModule, Version: "v0.37.3", Replace: &debug.Module{Version: "v0.37.4"}},
		}}, true, "v0.37.4"},
		"not linked": {&debug.BuildInfo{Deps: []*debug.Module{{Path: "k8s.io/api", Version: "v0.37.3"}}}, true, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := moduleVersion(tc.info, tc.ok); got != tc.want {
				t.Fatalf("moduleVersion = %q, want %q", got, tc.want)
			}
		})
	}
}
