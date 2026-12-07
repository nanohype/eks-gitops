package main

import (
	"reflect"
	"strings"
	"testing"
)

// The patch the ApplicationSets that hold a kube-system element carry: labels
// for every other namespace, nothing for kube-system.
const kubeSystemAwarePatch = `{{- if ne .namespace "kube-system" }}
spec:
  syncPolicy:
    managedNamespaceMetadata:
      labels:
        pod-security.kubernetes.io/enforce: {{ .podSecurity }}
        pod-security.kubernetes.io/enforce-version: v1.36
{{- end }}
`

func syncPolicy(opts ...string) map[string]any {
	list := make([]any, len(opts))
	for i, o := range opts {
		list[i] = o
	}
	return map[string]any{"syncOptions": list}
}

func TestATemplateRendersFromTheElement(t *testing.T) {
	item := renderItem{
		ID:      "x",
		Options: []string{"missingkey=error"},
		Params:  map[string]any{"namespace": "falco", "podSecurity": "privileged", "key": "team"},
		Spec: map[string]any{
			"destination": map[string]any{"namespace": "{{ .namespace }}"},
			"syncPolicy": map[string]any{
				"syncOptions": []any{"CreateNamespace=true"},
				"managedNamespaceMetadata": map[string]any{
					"labels": map[string]any{
						"pod-security.kubernetes.io/enforce": "{{ .podSecurity }}",
						// The controller renders map keys too.
						"example.com/{{ .key }}": "platform",
					},
				},
			},
		},
	}
	spec, err := renderOne(item)
	if err != nil {
		t.Fatal(err)
	}
	if spec.Destination.Namespace != "falco" {
		t.Errorf("namespace = %q", spec.Destination.Namespace)
	}
	want := map[string]string{"pod-security.kubernetes.io/enforce": "privileged", "example.com/team": "platform"}
	if got := spec.SyncPolicy.ManagedNamespaceMetadata.Labels; !reflect.DeepEqual(got, want) {
		t.Errorf("labels = %v, want %v", got, want)
	}
	if got := spec.SyncPolicy.SyncOptions; !reflect.DeepEqual(got, []string{"CreateNamespace=true"}) {
		t.Errorf("syncOptions = %v", got)
	}
}

func TestAnElementWithoutAFieldTheTemplateReadsFailsUnderMissingkeyError(t *testing.T) {
	item := renderItem{
		Options: []string{"missingkey=error"},
		Params:  map[string]any{"namespace": "falco"},
		Spec: map[string]any{"syncPolicy": map[string]any{"managedNamespaceMetadata": map[string]any{
			"labels": map[string]any{"pod-security.kubernetes.io/enforce": "{{ .podSecurity }}"},
		}}},
	}
	if _, err := renderOne(item); err == nil || !strings.Contains(err.Error(), "podSecurity") {
		t.Fatalf("err = %v, want a missing podSecurity", err)
	}
}

func TestAClusterParameterDoesNotRender(t *testing.T) {
	// No cluster's parameters are given, so a field that reads one fails.
	item := renderItem{
		Options: []string{"missingkey=error"},
		Spec:    map[string]any{"destination": map[string]any{"namespace": `{{ index .metadata.labels "environment" }}`}},
	}
	if _, err := renderOne(item); err == nil {
		t.Fatal("a field reading a cluster's labels rendered with no cluster")
	}
}

func TestThePatchLabelsEveryNamespaceButKubeSystem(t *testing.T) {
	for _, tc := range []struct {
		namespace string
		want      map[string]string
	}{
		{"cert-manager", map[string]string{
			"pod-security.kubernetes.io/enforce":         "baseline",
			"pod-security.kubernetes.io/enforce-version": "v1.36",
		}},
		{"kube-system", nil},
	} {
		t.Run(tc.namespace, func(t *testing.T) {
			params := map[string]any{"namespace": tc.namespace}
			if tc.namespace != "kube-system" {
				params["podSecurity"] = "baseline"
			}
			spec, err := renderOne(renderItem{
				Options: []string{"missingkey=error"},
				Params:  params,
				Spec: map[string]any{
					"destination": map[string]any{"namespace": "{{ .namespace }}"},
					"syncPolicy":  syncPolicy("CreateNamespace=true", "ServerSideApply=true"),
				},
				Patch: kubeSystemAwarePatch,
			})
			if err != nil {
				t.Fatal(err)
			}
			var got map[string]string
			if m := spec.SyncPolicy.ManagedNamespaceMetadata; m != nil {
				got = m.Labels
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("labels = %v, want %v", got, tc.want)
			}
			if want := []string{"CreateNamespace=true", "ServerSideApply=true"}; !reflect.DeepEqual(spec.SyncPolicy.SyncOptions, want) {
				t.Errorf("the patch changed syncOptions to %v", spec.SyncPolicy.SyncOptions)
			}
		})
	}
}

func TestAPatchMergesMapsAndReplacesLists(t *testing.T) {
	spec, err := renderOne(renderItem{
		Spec: map[string]any{"syncPolicy": map[string]any{
			"syncOptions": []any{"CreateNamespace=true", "ServerSideApply=true"},
			"managedNamespaceMetadata": map[string]any{
				"labels": map[string]any{"a": "1", "b": "2"},
			},
		}},
		Patch: "spec:\n  syncPolicy:\n    syncOptions: [ServerSideApply=true]\n    managedNamespaceMetadata:\n      labels:\n        b: null\n        c: '3'\n",
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"a": "1", "c": "3"}; !reflect.DeepEqual(spec.SyncPolicy.ManagedNamespaceMetadata.Labels, want) {
		t.Errorf("labels = %v, want %v", spec.SyncPolicy.ManagedNamespaceMetadata.Labels, want)
	}
	if want := []string{"ServerSideApply=true"}; !reflect.DeepEqual(spec.SyncPolicy.SyncOptions, want) {
		t.Errorf("syncOptions = %v, want %v", spec.SyncPolicy.SyncOptions, want)
	}
}

func TestAPatchThatRendersToNothingChangesNothing(t *testing.T) {
	spec, err := renderOne(renderItem{
		Params: map[string]any{"on": false},
		Spec:   map[string]any{"destination": map[string]any{"namespace": "velero"}},
		Patch:  "{{ if .on }}spec: {}{{ end }}",
	})
	if err != nil {
		t.Fatal(err)
	}
	if spec.Destination.Namespace != "velero" {
		t.Errorf("namespace = %q", spec.Destination.Namespace)
	}
}

func TestAPatchTheControllerWouldRefuseIsRefused(t *testing.T) {
	for name, tc := range map[string]struct{ patch, want string }{
		"not a mapping":         {"- a\n- b\n", "not a mapping"},
		"unparseable YAML":      {"spec: [\n", "does not parse"},
		"a strategic directive": {"spec:\n  syncPolicy:\n    $patch: delete\n", "strategic merge directive"},
		"a directive in a list": {"spec:\n  x:\n    - $retainKeys: [a]\n", "strategic merge directive"},
		"a label that is not a string": {
			"spec:\n  syncPolicy:\n    managedNamespaceMetadata:\n      labels:\n        enforce-version: 1.36\n",
			"not an Application's",
		},
		"a template that fails": {"{{ .missing.field }}", "templatePatch"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := renderOne(renderItem{Options: []string{"missingkey=error"}, Params: map[string]any{}, Spec: map[string]any{}, Patch: tc.patch})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one mentioning %q", err, tc.want)
			}
		})
	}
}

func TestTheFunctionsTheControllerRemovesAreUndefined(t *testing.T) {
	for _, fn := range []string{"env", "expandenv", "getHostByName"} {
		if _, err := execute("{{ "+fn+" \"x\" }}", nil, nil); err == nil || !strings.Contains(err.Error(), "not defined") {
			t.Errorf("%s: err = %v, want function not defined", fn, err)
		}
	}
	// And sprig's own are there.
	if got, err := execute(`{{ "a" | upper }}`, nil, nil); err != nil || got != "A" {
		t.Errorf("upper: %q, %v", got, err)
	}
}

func TestAnOptionTextTemplateDoesNotAcceptIsAnErrorNotAPanic(t *testing.T) {
	if _, err := execute("x", nil, []string{"missingkey=explode"}); err == nil {
		t.Fatal("an unknown option was accepted")
	}
	if _, err := execute("{{", nil, nil); err == nil || !strings.Contains(err.Error(), "parse") {
		t.Fatalf("an unparseable template: %v", err)
	}
}

func TestEveryItemIsAnsweredEvenWhenOneFails(t *testing.T) {
	resp := renderAll(renderRequest{Items: []renderItem{
		{ID: "bad", Options: []string{"missingkey=error"}, Spec: map[string]any{"destination": map[string]any{"namespace": "{{ .nope }}"}}},
		{ID: "good", Spec: map[string]any{"destination": map[string]any{"namespace": "keda"}}},
	}})
	if len(resp.Items) != 2 {
		t.Fatalf("%d answers for 2 items", len(resp.Items))
	}
	if resp.Items[0].ID != "bad" || resp.Items[0].Error == "" || resp.Items[0].Spec != nil {
		t.Errorf("bad: %+v", resp.Items[0])
	}
	if resp.Items[1].ID != "good" || resp.Items[1].Error != "" || resp.Items[1].Spec.Destination.Namespace != "keda" {
		t.Errorf("good: %+v", resp.Items[1])
	}
}

func TestMergePatchIsRFC7386(t *testing.T) {
	// The worked examples from RFC 7386 appendix A.
	for _, tc := range []struct{ target, patch, want any }{
		{map[string]any{"a": "b"}, map[string]any{"a": "c"}, map[string]any{"a": "c"}},
		{map[string]any{"a": "b"}, map[string]any{"b": "c"}, map[string]any{"a": "b", "b": "c"}},
		{map[string]any{"a": "b"}, map[string]any{"a": nil}, map[string]any{}},
		{map[string]any{"a": []any{"b"}}, map[string]any{"a": "c"}, map[string]any{"a": "c"}},
		{map[string]any{"a": "c"}, map[string]any{"a": []any{"b"}}, map[string]any{"a": []any{"b"}}},
		{map[string]any{"a": map[string]any{"b": "c"}}, map[string]any{"a": map[string]any{"b": "d", "c": nil}}, map[string]any{"a": map[string]any{"b": "d"}}},
		{[]any{"a", "b"}, []any{"c", "d"}, []any{"c", "d"}},
		{map[string]any{"a": "b"}, []any{"c"}, []any{"c"}},
		{[]any{"a", "b"}, map[string]any{"a": "b"}, map[string]any{"a": "b"}},
	} {
		if got := mergePatch(tc.target, tc.patch); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("mergePatch(%v, %v) = %v, want %v", tc.target, tc.patch, got, tc.want)
		}
	}
}

func TestAKeyOrListItemThatFailsFailsTheRender(t *testing.T) {
	for name, spec := range map[string]map[string]any{
		"a map key":    {"syncPolicy": map[string]any{"managedNamespaceMetadata": map[string]any{"labels": map[string]any{"{{ .nope }}": "x"}}}},
		"a list item":  {"syncPolicy": map[string]any{"syncOptions": []any{"CreateNamespace=true", "{{ .nope }}"}}},
		"a nested map": {"destination": map[string]any{"namespace": "{{ .nope }}"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := renderOne(renderItem{Options: []string{"missingkey=error"}, Spec: spec}); err == nil || !strings.Contains(err.Error(), "nope") {
				t.Fatalf("err = %v", err)
			}
		})
	}
}
