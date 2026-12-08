// Command promrules evaluates PromQL the way Prometheus does, over the series
// this catalog's alert-rule tests load, with the loader and the engine that
// promtool's own rule unit tests use (promql/promqltest's LazyLoader).
//
//	promrules evaluate   the instant vector each expression returns at each
//	                     evaluation time, over the series its test loads
//
// It reads one JSON request on stdin and writes one JSON response on stdout.
// scripts/check-alert-rule-tests.py builds the request from the alert rules the
// fleet renders and the tests under dashboards/tests, and judges the response
// the way Grafana's alerting judges a rule's query: this program decides nothing
// about the catalog. A load or a query that fails is part of the response, so
// one bad test is reported beside every other one rather than hiding them. Exit
// status 2 means the request itself could not be read, and that nothing was
// answered.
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
	if len(args) != 1 || args[0] != "evaluate" {
		fmt.Fprintln(stderr, "usage: promrules evaluate < request.json")
		return cannotRun
	}
	var req evaluateRequest
	if err := decode(stdin, &req); err != nil {
		fmt.Fprintf(stderr, "promrules evaluate: %v\n", err)
		return cannotRun
	}
	if err := json.NewEncoder(stdout).Encode(evaluateAll(req)); err != nil {
		fmt.Fprintf(stderr, "promrules evaluate: write the response: %v\n", err)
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
