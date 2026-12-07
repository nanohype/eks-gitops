// Command podsecurity answers the questions about this catalog's Pod Security
// Admission labels that only Go can answer the way the cluster does.
//
//	podsecurity render     what namespace metadata each ApplicationSet element
//	                       renders, as the ArgoCD ApplicationSet controller
//	                       renders it (render.go)
//	podsecurity kinds      which kinds the API server's PodSecurity admission
//	                       plugin reads a pod template from (evaluate.go)
//	podsecurity evaluate   whether a pod, or the pod template of a workload, is
//	                       admitted at a Pod Security level and version, by the
//	                       checks the API server's PodSecurity admission plugin
//	                       runs (evaluate.go)
//
// Each reads one JSON request on stdin and writes one JSON response on stdout.
// scripts/check-pod-security.py builds the requests and judges the responses;
// this program decides nothing about the catalog itself. A per-item failure
// (a template that does not render, an object with no pod template) is part of
// the response, so one bad element is reported beside every other one rather
// than hiding them. Exit status 2 means the request itself could not be read,
// and that nothing was answered.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// cannotRun is the exit status for a request this program could not answer at
// all, the same status the gates in scripts/ use for "could not run".
const cannotRun = 2

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// run is main without the process: it reads the request from stdin, writes the
// response to stdout, and returns the exit status.
func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: podsecurity render|kinds|evaluate < request.json")
		return cannotRun
	}
	var (
		response any
		err      error
	)
	switch args[0] {
	case "render":
		var req renderRequest
		if err = decode(stdin, &req); err == nil {
			response = renderAll(req)
		}
	case "kinds":
		var req struct{}
		if err = decode(stdin, &req); err == nil {
			response = podKinds()
		}
	case "evaluate":
		var req evaluateRequest
		if err = decode(stdin, &req); err == nil {
			response, err = evaluateAll(req)
		}
	default:
		fmt.Fprintf(stderr, "podsecurity: unknown command %q, want render, kinds or evaluate\n", args[0])
		return cannotRun
	}
	if err != nil {
		fmt.Fprintf(stderr, "podsecurity %s: %v\n", args[0], err)
		return cannotRun
	}
	if err := json.NewEncoder(stdout).Encode(response); err != nil {
		fmt.Fprintf(stderr, "podsecurity %s: write the response: %v\n", args[0], err)
		return cannotRun
	}
	return 0
}

// decode reads exactly one JSON value into v, refusing fields v does not
// declare: a request this program would half-read is one it cannot answer.
func decode(r io.Reader, v any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("read the request: %w", err)
	}
	if dec.More() {
		return fmt.Errorf("read the request: more than one JSON value on stdin")
	}
	return nil
}
