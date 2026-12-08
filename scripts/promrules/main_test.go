package main

import (
	"bytes"
	"encoding/json"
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
		"no command":           {nil, `{"evaluations":[]}`},
		"two commands":         {[]string{"evaluate", "evaluate"}, `{"evaluations":[]}`},
		"an unknown command":   {[]string{"render"}, `{"evaluations":[]}`},
		"not JSON":             {[]string{"evaluate"}, "evaluations:"},
		"a field nobody reads": {[]string{"evaluate"}, `{"evaluations":[],"extra":1}`},
		"two requests":         {[]string{"evaluate"}, `{"evaluations":[]} {"evaluations":[]}`},
		"an evaluation typo":   {[]string{"evaluate"}, `{"evaluations":[{"id":"a","expr":"up","times":[0]}]}`},
	} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := call(tc.args, tc.stdin)
			if code != cannotRun || stdout != "" || stderr == "" {
				t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
			}
		})
	}
}

func TestEvaluateAnswersOnStdout(t *testing.T) {
	code, stdout, stderr := call([]string{"evaluate"},
		`{"evaluations":[{"id":"up","load":"load 1m\n  up{job=\"a\"} 1x5\n","expr":"up","at":[60]}]}`)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q", code, stderr)
	}
	var resp evaluateResponse
	if err := json.Unmarshal([]byte(stdout), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Results) != 1 || len(resp.Results[0].Points) != 1 {
		t.Fatalf("%+v", resp)
	}
	got := resp.Results[0].Points[0].Samples
	if len(got) != 1 || got[0].Value != "1" || got[0].Labels["job"] != "a" || got[0].Labels["__name__"] != "up" {
		t.Fatalf("%+v", got)
	}
}

func TestAnEmptyRequestAnswersAnEmptyList(t *testing.T) {
	code, stdout, stderr := call([]string{"evaluate"}, `{"evaluations":[]}`)
	if code != 0 || stderr != "" || strings.TrimSpace(stdout) != `{"results":[]}` {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, bytes.ErrTooLarge }

func TestAResponseThatCannotBeWrittenIsACannotRun(t *testing.T) {
	var stderr bytes.Buffer
	code := run([]string{"evaluate"}, strings.NewReader(`{"evaluations":[]}`), failingWriter{}, &stderr)
	if code != cannotRun || !strings.Contains(stderr.String(), "write the response") {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
}
