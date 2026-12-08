// Command builtinkinds names every kind the API server serves without a
// CustomResourceDefinition, so that scripts/check-sync-waves.py can tell a
// rendered object of a built-in kind from one whose CRD an Application has to
// install first.
//
// The answer is the API server's own registration, at the version go.mod pins:
// client-go's scheme, which registers every group in k8s.io/api, and the two
// groups kube-apiserver serves through the servers it chains with its own,
// apiextensions.k8s.io (CustomResourceDefinition) from the
// apiextensions-apiserver and apiregistration.k8s.io (APIService) from the
// kube-aggregator. A scheme also registers the list, option and event kinds
// beside each object kind. No manifest renders one of those, so naming them
// changes no verdict.
//
// It takes no arguments, reads nothing, and writes one JSON object on stdout:
//
//	{"library": "<client-go's version>", "kinds": [{"group": "apps", "kind": "Deployment"}, ...]}
//
// The core group is the empty string. Exit status 2 means nothing was answered.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sort"

	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	apiregistrationv1 "k8s.io/kube-aggregator/pkg/apis/apiregistration/v1"
)

// cannotRun is the exit status for a question this program could not answer,
// the same status the gates in scripts/ use for "could not run".
const cannotRun = 2

// libraryModule is the module whose scheme registers the built-in groups.
const libraryModule = "k8s.io/client-go"

// chained registers the groups kube-apiserver serves through the servers it
// chains with its own, which client-go's scheme does not hold.
var chained = []func(*runtime.Scheme) error{
	apiextensionsv1.AddToScheme,
	apiregistrationv1.AddToScheme,
}

type kindRef struct {
	Group string `json:"group"`
	Kind  string `json:"kind"`
}

type response struct {
	Library string    `json:"library"`
	Kinds   []kindRef `json:"kinds"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run is main without the process: it writes the answer to stdout and returns
// the exit status.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: builtinkinds")
		return cannotRun
	}
	kinds, err := builtinKinds(chained)
	if err != nil {
		fmt.Fprintf(stderr, "builtinkinds: %v\n", err)
		return cannotRun
	}
	resp := response{Library: moduleVersion(debug.ReadBuildInfo()), Kinds: kinds}
	if err := json.NewEncoder(stdout).Encode(resp); err != nil {
		fmt.Fprintf(stderr, "builtinkinds: write the response: %v\n", err)
		return cannotRun
	}
	return 0
}

// builtinKinds is every (group, kind) client-go's scheme registers, and every
// one the `chained` registrations add, once each and sorted.
func builtinKinds(chained []func(*runtime.Scheme) error) ([]kindRef, error) {
	extra := runtime.NewScheme()
	for _, register := range chained {
		if err := register(extra); err != nil {
			return nil, fmt.Errorf("register a chained server's group: %w", err)
		}
	}
	seen := map[kindRef]bool{}
	for _, s := range []*runtime.Scheme{scheme.Scheme, extra} {
		for gvk := range s.AllKnownTypes() {
			seen[kindRef{Group: gvk.Group, Kind: gvk.Kind}] = true
		}
	}
	out := make([]kindRef, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Group != out[j].Group {
			return out[i].Group < out[j].Group
		}
		return out[i].Kind < out[j].Kind
	})
	return out, nil
}

// moduleVersion is the version of libraryModule a build linked, or "unknown"
// when the build carries no record of it.
func moduleVersion(info *debug.BuildInfo, ok bool) string {
	if !ok {
		return "unknown"
	}
	for _, dep := range info.Deps {
		if dep.Path == libraryModule {
			if dep.Replace != nil {
				return dep.Replace.Version
			}
			return dep.Version
		}
	}
	return "unknown"
}
