package main

// evaluate: whether a pod, or the pod a workload's template describes, is
// admitted at a Pod Security level and version. The checks are
// k8s.io/pod-security-admission's policy package at the version go.mod pins,
// the code the API server's PodSecurity admission plugin runs, so a verdict
// here is the API server's own and not a re-implementation of the standard.
//
// A workload is judged by its pod template, the way the admission plugin
// judges one when it warns or audits: the pods a controller creates from the
// template are what the namespace's enforce level admits or refuses.

import (
	"encoding/json"
	"fmt"
	"runtime/debug"

	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/pod-security-admission/api"
	"k8s.io/pod-security-admission/policy"
)

// libraryModule is the module whose checks answer every evaluation.
const libraryModule = "k8s.io/pod-security-admission"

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

// podSpecOf decodes an object and returns its pod metadata and spec, as
// admission.DefaultPodSpecExtractor.ExtractPodSpec does (admission/admission.go
// in k8s.io/pod-security-admission v0.36.7): the kinds it reads, and the
// template each keeps. That extractor is not imported because its package
// links client-go and the archived gopkg.in/yaml.v3 (see deps_test.go).
func podSpecOf(raw json.RawMessage) (*metav1.ObjectMeta, *corev1.PodSpec, error) {
	var tm metav1.TypeMeta
	if err := json.Unmarshal(raw, &tm); err != nil {
		return nil, nil, fmt.Errorf("decode the object: %w", err)
	}
	decode := func(into any) error {
		if err := json.Unmarshal(raw, into); err != nil {
			return fmt.Errorf("decode %s %s: %w", tm.APIVersion, tm.Kind, err)
		}
		return nil
	}
	switch gvk := tm.APIVersion + "/" + tm.Kind; gvk {
	case "v1/Pod":
		var o corev1.Pod
		if err := decode(&o); err != nil {
			return nil, nil, err
		}
		return &o.ObjectMeta, &o.Spec, nil
	case "v1/PodTemplate":
		var o corev1.PodTemplate
		if err := decode(&o); err != nil {
			return nil, nil, err
		}
		return fromTemplate(&o.Template)
	case "v1/ReplicationController":
		var o corev1.ReplicationController
		if err := decode(&o); err != nil {
			return nil, nil, err
		}
		return fromTemplate(o.Spec.Template)
	case "apps/v1/ReplicaSet":
		var o appsv1.ReplicaSet
		if err := decode(&o); err != nil {
			return nil, nil, err
		}
		return fromTemplate(&o.Spec.Template)
	case "apps/v1/Deployment":
		var o appsv1.Deployment
		if err := decode(&o); err != nil {
			return nil, nil, err
		}
		return fromTemplate(&o.Spec.Template)
	case "apps/v1/DaemonSet":
		var o appsv1.DaemonSet
		if err := decode(&o); err != nil {
			return nil, nil, err
		}
		return fromTemplate(&o.Spec.Template)
	case "apps/v1/StatefulSet":
		var o appsv1.StatefulSet
		if err := decode(&o); err != nil {
			return nil, nil, err
		}
		return fromTemplate(&o.Spec.Template)
	case "batch/v1/Job":
		var o batchv1.Job
		if err := decode(&o); err != nil {
			return nil, nil, err
		}
		return fromTemplate(&o.Spec.Template)
	case "batch/v1/CronJob":
		var o batchv1.CronJob
		if err := decode(&o); err != nil {
			return nil, nil, err
		}
		return fromTemplate(&o.Spec.JobTemplate.Spec.Template)
	default:
		return nil, nil, fmt.Errorf("%s holds no pod template the PodSecurity admission plugin reads", gvk)
	}
}

func fromTemplate(t *corev1.PodTemplateSpec) (*metav1.ObjectMeta, *corev1.PodSpec, error) {
	if t == nil {
		return nil, nil, nil
	}
	return &t.ObjectMeta, &t.Spec, nil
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
