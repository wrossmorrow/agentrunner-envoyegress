package proctor

import (
	"os/exec"
	"strings"
	"testing"
)

// TestPureCoreImports enforces the package's purity constraint in CI: the
// transitive dependency closure of internal/proctor must not contain
// controller-runtime, gRPC, or client-go (or any other heavy wiring
// dependency). The command is run from the package directory, so "." is the
// package under test.
func TestPureCoreImports(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", ".").Output()
	if err != nil {
		t.Fatalf("go list -deps . failed: %v", err)
	}
	forbidden := []string{
		"sigs.k8s.io/controller-runtime",
		"google.golang.org/grpc",
		"k8s.io/client-go",
		"k8s.io/api",
		"k8s.io/apimachinery",
	}
	for _, line := range strings.Split(string(out), "\n") {
		for _, f := range forbidden {
			if strings.Contains(line, f) {
				t.Errorf("internal/proctor transitively imports forbidden package %q (via %q)", f, line)
			}
		}
	}
}
