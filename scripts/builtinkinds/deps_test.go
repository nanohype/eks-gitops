package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestNoArchivedYAMLModuleIsLinked holds this module to what the repository's
// other Go modules hold themselves to: no package it compiles, its tests
// included, comes from the archived gopkg.in/yaml path. Renovate's gomod
// manager cannot apply a replacement update, so the build graph is read
// instead.
func TestNoArchivedYAMLModuleIsLinked(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-test", "./...").Output()
	if err != nil {
		t.Fatalf("go list -deps -test ./...: %v", err)
	}
	pkgs := strings.Fields(string(out))
	if len(pkgs) == 0 {
		t.Fatal("go list -deps -test ./... listed no packages, so nothing was checked")
	}
	for _, pkg := range pkgs {
		if strings.HasPrefix(pkg, "gopkg.in/yaml.") {
			t.Errorf("%s is linked; parse YAML with sigs.k8s.io/yaml", pkg)
		}
	}
}
