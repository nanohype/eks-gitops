package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func call(args []string, stdin string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestARequestThatCannotBeReadAnswersNothing(t *testing.T) {
	for name, tc := range map[string]struct {
		args  []string
		stdin string
	}{
		"no command":             {nil, "{}"},
		"two commands":           {[]string{"render", "evaluate"}, "{}"},
		"an unknown command":     {[]string{"lint"}, "{}"},
		"not JSON":               {[]string{"render"}, "items:"},
		"a field nobody reads":   {[]string{"render"}, `{"items":[],"extra":1}`},
		"two requests":           {[]string{"evaluate"}, `{"subjects":[]} {"subjects":[]}`},
		"an evaluate field typo": {[]string{"evaluate"}, `{"subject":[]}`},
		"a kinds field":          {[]string{"kinds"}, `{"kind":"Pod"}`},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := call(tc.args, tc.stdin)
			if code != cannotRun || stdout != "" || stderr == "" {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
		})
	}
}

func TestRenderAnswersOnStdout(t *testing.T) {
	code, stdout, stderr := call([]string{"render"}, `{"items":[{"id":"velero","options":["missingkey=error"],
	  "params":{},"spec":{"destination":{"namespace":"velero"}},"patch":""}]}`)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	var resp renderResponse
	if err := json.Unmarshal([]byte(stdout), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Items) != 1 || resp.Items[0].Spec.Destination.Namespace != "velero" {
		t.Fatalf("%+v", resp)
	}
}

func TestKindsAnswersOnStdout(t *testing.T) {
	code, stdout, stderr := call([]string{"kinds"}, `{}`)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	var resp kindsResponse
	if err := json.Unmarshal([]byte(stdout), &resp); err != nil {
		t.Fatal(err)
	}
	for _, k := range resp.Kinds {
		if k == (kindRef{APIVersion: "apps/v1", Kind: "Deployment"}) {
			return
		}
	}
	t.Fatalf("no apps/v1 Deployment among %+v", resp.Kinds)
}

func TestEvaluateAnswersOnStdout(t *testing.T) {
	code, stdout, stderr := call([]string{"evaluate"}, `{"subjects":[{"id":"p","level":"baseline","version":"v1.36",
	  "object":{"apiVersion":"v1","kind":"Pod","spec":{"containers":[{"name":"c","image":"i"}]}}}]}`)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	var resp evaluateResponse
	if err := json.Unmarshal([]byte(stdout), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Results) != 1 || !resp.Results[0].Allowed || resp.Library == "" {
		t.Fatalf("%+v", resp)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestAResponseThatCannotBeWrittenIsCannotRun(t *testing.T) {
	var stderr bytes.Buffer
	code := run([]string{"render"}, strings.NewReader(`{"items":[]}`), failingWriter{}, &stderr)
	if code != cannotRun || !strings.Contains(stderr.String(), "write the response") {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
}
