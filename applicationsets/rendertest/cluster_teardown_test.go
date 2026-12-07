package rendertest

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"go.yaml.in/yaml/v4"
)

// clusterAppNameTemplate is the name the clusters ApplicationSet gives each
// cluster's Application. The ApplicationSet controller deletes every Application
// whose name it no longer generates, so changing this deletes every cluster's
// Application at once.
const clusterAppNameTemplate = "cluster-{{ .path.basename }}-{{ .metadata.name }}"

// TestClusterTeardownFollowsTheClusterFile holds
// applicationsets/opt-in/clusters-appset.yaml to what its comment says about
// teardown. Deleting a cluster's file tears the cluster down, and renaming the
// generated Application tears down every cluster. Both rest on ArgoCD's cascade:
// the ApplicationSet controller adds the resources-finalizer to every
// Application it generates, unless syncPolicy.preserveResourcesOnDeletion is set
// or the template names finalizers of its own (applicationset/utils/utils.go,
// ArgoCD v3.4.2).
func TestClusterTeardownFollowsTheClusterFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "opt-in", "clusters-appset.yaml"))
	if err != nil {
		t.Fatalf("read clusters-appset.yaml: %v", err)
	}
	var doc struct {
		Spec struct {
			SyncPolicy struct {
				PreserveResourcesOnDeletion bool `yaml:"preserveResourcesOnDeletion"`
			} `yaml:"syncPolicy"`
			Template struct {
				Metadata struct {
					Name       string   `yaml:"name"`
					Finalizers []string `yaml:"finalizers"`
				} `yaml:"metadata"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse clusters-appset.yaml: %v", err)
	}

	if doc.Spec.SyncPolicy.PreserveResourcesOnDeletion {
		t.Error("syncPolicy.preserveResourcesOnDeletion is set, so deleting a cluster's file " +
			"no longer tears the cluster down, which the appset's comment says it does")
	}
	if f := doc.Spec.Template.Metadata.Finalizers; len(f) > 0 &&
		!slices.Contains(f, "resources-finalizer.argocd.argoproj.io") {
		t.Errorf("the template names finalizers %v without resources-finalizer.argocd.argoproj.io, "+
			"so the controller adds none and a deleted cluster file leaves its Cluster CR running", f)
	}
	if got := doc.Spec.Template.Metadata.Name; got != clusterAppNameTemplate {
		t.Errorf("the generated Application's name template is %q, not %q. Renaming it deletes "+
			"every Application under the old name with cascade, which tears down every cluster; "+
			"a deliberate rename sets preserveResourcesOnDeletion first (see the appset's comment)",
			got, clusterAppNameTemplate)
	}
}
