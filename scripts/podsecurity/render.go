package main

// render: the namespace metadata an ApplicationSet element produces, rendered
// the way the ArgoCD ApplicationSet controller renders it (argo-cd v3.4.2):
//
//   - With goTemplate, every string the template holds, map keys included, is
//     executed as a Go text/template, with sprig's generic functions and the
//     ApplicationSet's goTemplateOptions (applicationset/utils/utils.go, Render
//     and Replace).
//   - The templatePatch is then executed as a single template, converted from
//     YAML to JSON, and applied to the rendered Application as a strategic merge
//     patch (applicationset/controllers/template/patch.go).
//
// Only the fields the Pod Security gate reads are rendered, and the request
// carries only those: spec.destination.namespace, spec.syncPolicy.syncOptions
// and spec.syncPolicy.managedNamespaceMetadata. A namespace's level is a
// property of the namespace on every cluster, so the gate renders these fields
// from the element alone, without any cluster's parameters. Under
// missingkey=error, a field that reads a cluster's labels fails to render here
// rather than rendering one cluster's answer.
//
// The controller adds five functions of its own to sprig's: normalize,
// slugify, toYaml, fromYaml and fromYamlArray. None is defined here. No field
// this gate renders calls one, and a field that did would fail here with
// "function not defined" rather than render differently.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"text/template"

	"github.com/Masterminds/sprig/v3"
	"sigs.k8s.io/yaml"
)

// funcMap is sprig's generic function map less the three functions the
// controller deletes from it (utils.go init): env, expandenv, getHostByName.
var funcMap = func() template.FuncMap {
	m := sprig.GenericFuncMap()
	for _, name := range []string{"env", "expandenv", "getHostByName"} {
		delete(m, name)
	}
	return m
}()

type renderRequest struct {
	Items []renderItem `json:"items"`
}

// renderItem is one Application to render: one ApplicationSet element, or the
// ApplicationSet's template alone when it has no list generator.
type renderItem struct {
	ID string `json:"id"`
	// Options are the ApplicationSet's goTemplateOptions, e.g. missingkey=error.
	Options []string `json:"options"`
	// Params are the element's fields, which the template reads as .name.
	Params map[string]any `json:"params"`
	// Spec is the template's spec, reduced to the fields named above.
	Spec map[string]any `json:"spec"`
	// Patch is the ApplicationSet's templatePatch, or empty.
	Patch string `json:"patch"`
}

type renderResponse struct {
	Items []renderResult `json:"items"`
}

type renderResult struct {
	ID    string        `json:"id"`
	Spec  *renderedSpec `json:"spec,omitempty"`
	Error string        `json:"error,omitempty"`
}

// renderedSpec is the rendered fields, decoded into the shapes the
// Application type gives them (pkg/apis/application/v1alpha1/types.go). The
// controller decodes the patched Application into that type, so a patch that
// writes, say, a number where a label value belongs fails there; it fails here
// for the same reason.
type renderedSpec struct {
	Destination struct {
		Namespace string `json:"namespace,omitempty"`
	} `json:"destination"`
	SyncPolicy struct {
		SyncOptions              []string                  `json:"syncOptions,omitempty"`
		ManagedNamespaceMetadata *managedNamespaceMetadata `json:"managedNamespaceMetadata,omitempty"`
	} `json:"syncPolicy"`
}

type managedNamespaceMetadata struct {
	Labels      map[string]string `json:"labels,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

func renderAll(req renderRequest) renderResponse {
	out := renderResponse{Items: make([]renderResult, 0, len(req.Items))}
	for _, item := range req.Items {
		spec, err := renderOne(item)
		result := renderResult{ID: item.ID, Spec: spec}
		if err != nil {
			result.Error = err.Error()
		}
		out.Items = append(out.Items, result)
	}
	return out
}

func renderOne(item renderItem) (*renderedSpec, error) {
	params := item.Params
	if params == nil {
		params = map[string]any{}
	}
	rendered, err := renderValue(item.Spec, params, item.Options)
	if err != nil {
		return nil, err
	}
	doc := map[string]any{"spec": rendered}
	if item.Patch != "" {
		if doc, err = applyPatch(doc, item.Patch, params, item.Options); err != nil {
			return nil, err
		}
	}
	raw, err := json.Marshal(doc["spec"])
	if err != nil {
		return nil, fmt.Errorf("encode the rendered spec: %w", err)
	}
	var spec renderedSpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("the rendered spec is not an Application's: %w", err)
	}
	return &spec, nil
}

// templateOptions are the options text/template accepts. Option panics on any
// other, so an ApplicationSet naming one is an error here instead.
var templateOptions = map[string]bool{
	"missingkey=default": true,
	"missingkey=invalid": true,
	"missingkey=zero":    true,
	"missingkey=error":   true,
}

// execute runs one template string with the element's params.
func execute(text string, params map[string]any, options []string) (string, error) {
	tmpl := template.New("").Funcs(funcMap)
	for _, opt := range options {
		if !templateOptions[opt] {
			return "", fmt.Errorf("goTemplateOptions names %q, which text/template does not accept", opt)
		}
		tmpl = tmpl.Option(opt)
	}
	tmpl, err := tmpl.Parse(text)
	if err != nil {
		return "", fmt.Errorf("parse %q: %w", text, err)
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, params); err != nil {
		return "", fmt.Errorf("execute %q: %w", text, err)
	}
	return buf.String(), nil
}

// renderValue renders every string in v, map keys included, as the controller's
// deeplyReplace does.
func renderValue(v any, params map[string]any, options []string) (any, error) {
	switch t := v.(type) {
	case string:
		return execute(t, params, options)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			key, err := execute(k, params, options)
			if err != nil {
				return nil, err
			}
			rendered, err := renderValue(val, params, options)
			if err != nil {
				return nil, err
			}
			out[key] = rendered
		}
		return out, nil
	case []any:
		out := make([]any, len(t))
		for i, val := range t {
			rendered, err := renderValue(val, params, options)
			if err != nil {
				return nil, err
			}
			out[i] = rendered
		}
		return out, nil
	default:
		return v, nil
	}
}

// applyPatch renders the templatePatch and merges it into doc.
//
// The controller applies it as a strategic merge patch against the Application
// type. On the fields rendered here that is a JSON merge patch (RFC 7386): no
// field under spec.destination or spec.syncPolicy carries a patch strategy or
// merge key, so a map merges key by key, a list is replaced whole, and null
// deletes. Two things differ and are handled as the controller's library
// handles them: a patch that renders to nothing (null) changes nothing, and
// one that is not a mapping is an error. The directives only strategic merge
// reads ($patch, $retainKeys, $setElementOrder...) are refused rather than
// merged as ordinary keys.
func applyPatch(doc map[string]any, patch string, params map[string]any, options []string) (map[string]any, error) {
	text, err := execute(patch, params, options)
	if err != nil {
		return nil, fmt.Errorf("templatePatch: %w", err)
	}
	raw, err := yaml.YAMLToJSON([]byte(text))
	if err != nil {
		return nil, fmt.Errorf("templatePatch rendered YAML that does not parse: %w", err)
	}
	var p any
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, fmt.Errorf("templatePatch: %w", err)
	}
	if p == nil {
		return doc, nil
	}
	obj, ok := p.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("templatePatch rendered %s, not a mapping", strings.TrimSpace(string(raw)))
	}
	if key := directive(obj); key != "" {
		return nil, fmt.Errorf("templatePatch uses the strategic merge directive %q, which this gate does not apply", key)
	}
	return mergePatch(doc, obj).(map[string]any), nil
}

// directive returns the first key at any depth that names a strategic merge
// directive, or "".
func directive(v any) string {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if strings.HasPrefix(k, "$") {
				return k
			}
			if d := directive(val); d != "" {
				return d
			}
		}
	case []any:
		for _, val := range t {
			if d := directive(val); d != "" {
				return d
			}
		}
	}
	return ""
}

// mergePatch is RFC 7386's MergePatch, verbatim: a patch object merges into a
// target object key by key, null removes a key, and anything else replaces.
func mergePatch(target, patch any) any {
	p, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	t, ok := target.(map[string]any)
	if !ok {
		t = map[string]any{}
	}
	for k, v := range p {
		if v == nil {
			delete(t, k)
			continue
		}
		t[k] = mergePatch(t[k], v)
	}
	return t
}
