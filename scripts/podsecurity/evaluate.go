package main

// evaluate: whether a pod, or the pod a workload's template describes, is
// admitted at a Pod Security level and version. Both halves are
// k8s.io/pod-security-admission's, at the version go.mod pins: the template is
// the one its admission package extracts, and the checks are its policy
// package. That is the code the API server's PodSecurity admission plugin
// runs, so a verdict here is the API server's own and not a re-implementation
// of the standard.
//
// A workload is judged by its pod template, the way the admission plugin
// judges one when it warns or audits: the pods a controller creates from the
// template are what the namespace's enforce level admits or refuses.

import (
	"encoding/json"
	"fmt"
	"reflect"
	"runtime/debug"
	"sort"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/pod-security-admission/admission"
	"k8s.io/pod-security-admission/api"
	"k8s.io/pod-security-admission/policy"
)

// libraryModule is the module whose checks answer every evaluation.
const libraryModule = "k8s.io/pod-security-admission"

// extractor is the admission plugin's own: which objects carry a pod template,
// and which template each one carries.
var extractor = admission.DefaultPodSpecExtractor{}

// decoder reads an object of any built-in kind into its Go type, with no
// conversion and no defaulting.
var decoder = scheme.Codecs.UniversalDeserializer()

// kindsResponse names every kind the extractor reads a pod template from.
type kindsResponse struct {
	Kinds []kindRef `json:"kinds"`
}

type kindRef struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
}

// podKinds is every built-in kind the extractor reads a pod template from:
// each type client-go's scheme registers, offered to the extractor empty, and
// kept when the extractor reads it rather than refusing it. The list is the
// extractor's answer, so a version of the library that reads another kind
// moves it.
func podKinds() kindsResponse {
	out := kindsResponse{Kinds: []kindRef{}}
	for gvk, typ := range scheme.Scheme.AllKnownTypes() {
		obj, ok := reflect.New(typ).Interface().(runtime.Object)
		if !ok {
			continue
		}
		if _, _, err := extractor.ExtractPodSpec(obj); err == nil {
			out.Kinds = append(out.Kinds, kindRef{APIVersion: gvk.GroupVersion().String(), Kind: gvk.Kind})
		}
	}
	sort.Slice(out.Kinds, func(i, j int) bool {
		a, b := out.Kinds[i], out.Kinds[j]
		if a.APIVersion != b.APIVersion {
			return a.APIVersion < b.APIVersion
		}
		return a.Kind < b.Kind
	})
	return out
}

type evaluateRequest struct {
	Subjects []subject `json:"subjects"`
}

// subject is one object to judge, with the enforce level and version of the
// namespace it lands in, written as the namespace's labels write them:
// "baseline" and "v1.36".
type subject struct {
	ID      string          `json:"id"`
	Level   string          `json:"level"`
	Version string          `json:"version"`
	Object  json.RawMessage `json:"object"`
}

type evaluateResponse struct {
	// Library is the version of k8s.io/pod-security-admission that answered.
	Library string    `json:"library"`
	Results []verdict `json:"results"`
}

type verdict struct {
	ID      string `json:"id"`
	Allowed bool   `json:"allowed"`
	// Forbidden is what the API server puts after `violates PodSecurity
	// "<level>:<version>":` when it refuses the pod, e.g. `hostPath volumes
	// (volumes "varlogpods")`.
	Forbidden string `json:"forbidden,omitempty"`
	Error     string `json:"error,omitempty"`
}

func evaluateAll(req evaluateRequest) (evaluateResponse, error) {
	// No emulation version, as an API server that emulates no older minor
	// constructs it. It caps only "latest" and versions newer than this
	// library, and the namespaces here pin theirs.
	evaluator, err := policy.NewEvaluator(policy.DefaultChecks(), nil)
	if err != nil {
		return evaluateResponse{}, fmt.Errorf("build the evaluator: %w", err)
	}
	out := evaluateResponse{Library: libraryVersion(), Results: make([]verdict, 0, len(req.Subjects))}
	for _, s := range req.Subjects {
		v := verdict{ID: s.ID}
		allowed, forbidden, err := evaluateOne(evaluator, s)
		if err != nil {
			v.Error = err.Error()
		} else {
			v.Allowed, v.Forbidden = allowed, forbidden
		}
		out.Results = append(out.Results, v)
	}
	return out, nil
}

func evaluateOne(evaluator policy.Evaluator, s subject) (bool, string, error) {
	level, err := api.ParseLevel(s.Level)
	if err != nil {
		return false, "", fmt.Errorf("level %q: %w", s.Level, err)
	}
	version, err := api.ParseVersion(s.Version)
	if err != nil {
		return false, "", fmt.Errorf("version %q: %w", s.Version, err)
	}
	meta, spec, err := podSpecOf(s.Object)
	if err != nil {
		return false, "", err
	}
	if spec == nil {
		// The admission plugin admits an object with no pod template: no pod
		// will be created from it.
		return true, "", nil
	}
	result := policy.AggregateCheckResults(evaluator.EvaluatePod(api.LevelVersion{Level: level, Version: version}, meta, spec))
	return result.Allowed, result.ForbiddenDetail(), nil
}

// podSpecOf decodes an object into its built-in Go type and returns the pod
// metadata and spec the admission plugin's extractor reads from it, or none
// when the object carries no template.
func podSpecOf(raw json.RawMessage) (*metav1.ObjectMeta, *corev1.PodSpec, error) {
	obj, gvk, err := decoder.Decode(raw, nil, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("decode the object: %w", err)
	}
	meta, spec, err := extractor.ExtractPodSpec(obj)
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s holds no pod template the PodSecurity admission plugin reads", gvk.GroupVersion(), gvk.Kind)
	}
	return meta, spec, nil
}

// libraryVersion is the version of k8s.io/pod-security-admission this binary
// was built with, from its build information.
func libraryVersion() string {
	return moduleVersion(debug.ReadBuildInfo())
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
