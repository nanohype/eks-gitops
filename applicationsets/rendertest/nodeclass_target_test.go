package rendertest

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestEC2NodeClassPatchReachesEveryBaseClass holds the appset's per-cluster
// EC2NodeClass patch to every class addons/operations/karpenter-resources ships.
// The patch is what gives a class its cluster's node role, subnets and security
// groups, adopt-mode subnet ids included. A class the target leaves out keeps the
// overlay's primary-cluster defaults, and on an adopt-mode cluster a tag selector
// that finds no subnet, so nothing launches from it.
func TestEC2NodeClassPatchReachesEveryBaseClass(t *testing.T) {
	target := loadEC2NodeClassTarget(t)
	classes := baseEC2NodeClasses(t)

	// The catalog's Druid NodePools launch from the platform's `druid` class
	// (catalog/druid/chart/templates/_helpers.tpl and task/base/nodepool.yaml).
	// Renaming or dropping it leaves every Druid NodePool naming a class that does
	// not exist.
	found := false
	for _, name := range classes {
		found = found || name == "druid"
		if target.Name != "" && target.Name != name {
			t.Errorf("EC2NodeClass %q is in the karpenter-resources base, but the appset's patch targets only %q", name, target.Name)
		}
	}
	if !found {
		t.Errorf("the karpenter-resources base ships no EC2NodeClass named druid; it has %v", classes)
	}
	if target.LabelSelector != "" || target.AnnotationSelector != "" {
		t.Errorf("the patch target narrows by selector (label %q, annotation %q), so a class can be left out",
			target.LabelSelector, target.AnnotationSelector)
	}
}

type kustomizeTarget struct {
	Kind               string `yaml:"kind"`
	Name               string `yaml:"name"`
	LabelSelector      string `yaml:"labelSelector"`
	AnnotationSelector string `yaml:"annotationSelector"`
}

// loadEC2NodeClassTarget returns the target of the appset's one EC2NodeClass patch.
func loadEC2NodeClassTarget(t *testing.T) kustomizeTarget {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "addons-operations-kustomize.yaml"))
	if err != nil {
		t.Fatalf("read appset: %v", err)
	}
	var doc struct {
		Spec struct {
			Template struct {
				Spec struct {
					Source struct {
						Kustomize struct {
							Patches []struct {
								Target kustomizeTarget `yaml:"target"`
							} `yaml:"patches"`
						} `yaml:"kustomize"`
					} `yaml:"source"`
				} `yaml:"spec"`
			} `yaml:"template"`
		} `yaml:"spec"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse appset: %v", err)
	}
	var targets []kustomizeTarget
	for _, p := range doc.Spec.Template.Spec.Source.Kustomize.Patches {
		if p.Target.Kind == "EC2NodeClass" {
			targets = append(targets, p.Target)
		}
	}
	if len(targets) != 1 {
		t.Fatalf("found %d EC2NodeClass patches in addons-operations-kustomize.yaml, want 1", len(targets))
	}
	return targets[0]
}

// baseEC2NodeClasses names every EC2NodeClass the karpenter-resources base
// kustomization lists among its resources.
func baseEC2NodeClasses(t *testing.T) []string {
	t.Helper()
	base := filepath.Join("..", "..", "addons", "operations", "karpenter-resources", "base")
	raw, err := os.ReadFile(filepath.Join(base, "kustomization.yaml"))
	if err != nil {
		t.Fatalf("read the karpenter-resources base kustomization: %v", err)
	}
	var kust struct {
		Resources []string `yaml:"resources"`
	}
	if err := yaml.Unmarshal(raw, &kust); err != nil {
		t.Fatalf("parse the karpenter-resources base kustomization: %v", err)
	}
	var names []string
	for _, res := range kust.Resources {
		body, err := os.ReadFile(filepath.Join(base, res))
		if err != nil {
			t.Fatalf("read %s: %v", res, err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(body))
		for {
			var obj struct {
				Kind     string `yaml:"kind"`
				Metadata struct {
					Name string `yaml:"name"`
				} `yaml:"metadata"`
			}
			err := dec.Decode(&obj)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				t.Fatalf("parse %s: %v", res, err)
			}
			if obj.Kind == "EC2NodeClass" {
				names = append(names, obj.Metadata.Name)
			}
		}
	}
	if len(names) == 0 {
		t.Fatal("the karpenter-resources base lists no EC2NodeClass, so nothing here was checked")
	}
	return names
}
