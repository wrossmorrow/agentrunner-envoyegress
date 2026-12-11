package proctorclient_test

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoCmdOrInternalImportsProctorClient enforces the package's import
// boundary (issue #92): this client is for EXTERNAL control-plane apps
// only. If a cmd/ or internal/ package imported it, the binaries'
// transitive closure would grow pkg/, and the Dockerfile drift guard
// (TestDockerfilesCopyAllImportedSource in deploy/manifests_test.go) would
// demand images/*/Dockerfile COPY updates — and in-repo components already
// own their channels (internal/proctorsrv, internal/intake), so this
// package has no in-repo consumer to serve.
func TestNoCmdOrInternalImportsProctorClient(t *testing.T) {
	clientPkg := readModulePath(t) + "/pkg/proctorclient"

	for _, root := range []string{"../../cmd", "../../internal"} {
		err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() || !strings.HasSuffix(path, ".go") {
				return nil
			}
			fset := token.NewFileSet()
			f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
			if perr != nil {
				t.Errorf("parse %s: %v", path, perr)
				return nil
			}
			for _, imp := range f.Imports {
				importPath := strings.Trim(imp.Path.Value, `"`)
				if importPath == clientPkg {
					t.Errorf("%s imports %s: pkg/proctorclient is for external consumers only "+
						"(in-repo components use internal/proctorsrv / internal/intake; an in-repo "+
						"import would trip TestDockerfilesCopyAllImportedSource)", path, clientPkg)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", root, err)
		}
	}
}

// readModulePath returns the module path declared in the root go.mod.
func readModulePath(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		if mod, ok := strings.CutPrefix(strings.TrimSpace(line), "module "); ok {
			return strings.TrimSpace(mod)
		}
	}
	t.Fatalf("go.mod declares no module path")
	return ""
}
