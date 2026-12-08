package directload_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/securego/gosec/v2/internal/directload"
)

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	app, modCache, cache string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	base := t.TempDir()
	f := fixture{app: filepath.Join(base, "app"), modCache: filepath.Join(base, "modcache"), cache: filepath.Join(base, "cache")}

	depDir := filepath.Join(f.modCache, "example.com", "!upper@v1.0.0")
	writeFile(t, filepath.Join(depDir, "go.mod"), "module example.com/Upper\n\ngo 1.22\n")
	writeFile(t, filepath.Join(depDir, "dep.go"), "package dep\n\nimport \"errors\"\n\ntype T struct{ Err error }\n\nfunc New() T { return T{Err: errors.New(\"x\")} }\n")
	writeFile(t, filepath.Join(base, "local", "go.mod"), "module example.com/local\n\ngo 1.22\n")
	writeFile(t, filepath.Join(base, "local", "local.go"), "package local\n\nconst Name = \"local\"\n")

	writeFile(t, filepath.Join(f.app, "go.mod"), `module example.com/app

go 1.22

require (
	example.com/Upper v1.0.0
	example.com/local v0.0.0
)

replace example.com/local => ../local
`)
	writeFile(t, filepath.Join(f.app, "main.go"), `package main

import (
	dep "example.com/Upper"
	"example.com/app/sub"
	"example.com/local"
)

func main() {
	_ = dep.New().Err
	_ = local.Name
	sub.Run()
}
`)
	writeFile(t, filepath.Join(f.app, "sub", "sub.go"), "package sub\n\nfunc Run() {}\n")
	writeFile(t, filepath.Join(f.app, "missing", "missing.go"), "package missing\n\nimport \"example.com/nowhere\"\n\nvar _ = nowhere.X\n")
	return f
}

func (f fixture) load(t *testing.T, dirs ...string) map[string]*packages.Package {
	t.Helper()
	var mu sync.Mutex
	loaded := make(map[string]*packages.Package)
	err := directload.Load(directload.Config{ModRoot: f.app, Concurrency: 2, CacheDir: f.cache, ModCache: f.modCache}, dirs, func(pkg *packages.Package, _ string) {
		mu.Lock()
		defer mu.Unlock()
		loaded[pkg.PkgPath] = pkg
	})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return loaded
}

func TestLoadResolvesModuleCacheReplacedAndMainModuleImports(t *testing.T) {
	f := newFixture(t)
	dirs := []string{f.app, filepath.Join(f.app, "sub"), filepath.Join(f.app, "missing")}

	for _, run := range []string{"from source", "from cache"} {
		loaded := f.load(t, dirs...)

		main := loaded["example.com/app"]
		if main == nil || len(main.Errors) > 0 || main.IllTyped {
			t.Fatalf("%s: main package not loaded cleanly: %+v", run, main.Errors)
		}
		var depPkgs []string
		for ident, obj := range main.TypesInfo.Uses {
			if ident.Name == "New" || ident.Name == "Name" {
				depPkgs = append(depPkgs, obj.Pkg().Path())
			}
		}
		if len(depPkgs) != 2 || !strings.Contains(strings.Join(depPkgs, ","), "example.com/Upper") || !strings.Contains(strings.Join(depPkgs, ","), "example.com/local") {
			t.Fatalf("%s: imported objects not resolved: %v", run, depPkgs)
		}

		missing := loaded["example.com/app/missing"]
		if missing == nil || !missing.IllTyped || !strings.Contains(missing.Errors[0].Msg, "example.com/nowhere") {
			t.Fatalf("%s: expected an import error for the missing module, got %+v", run, missing)
		}
	}

	cached, err := os.ReadDir(filepath.Join(f.cache, "types"))
	if err != nil || len(cached) == 0 {
		t.Fatalf("expected cached type data, got %v %v", cached, err)
	}
}

func TestLoadLeavesWorkspacesAndOldModulesToTheGoCommand(t *testing.T) {
	f := newFixture(t)
	writeFile(t, filepath.Join(f.app, "go.work"), "go 1.22\n\nuse .\n")
	err := directload.Load(directload.Config{ModRoot: f.app, ModCache: f.modCache}, []string{f.app}, func(*packages.Package, string) {})
	if !errors.Is(err, directload.ErrUnsupported) {
		t.Fatalf("workspace: expected ErrUnsupported, got %v", err)
	}

	old := t.TempDir()
	writeFile(t, filepath.Join(old, "go.mod"), "module example.com/old\n\ngo 1.16\n")
	err = directload.Load(directload.Config{ModRoot: old, ModCache: f.modCache}, []string{old}, func(*packages.Package, string) {})
	if !errors.Is(err, directload.ErrUnsupported) {
		t.Fatalf("go 1.16 module: expected ErrUnsupported, got %v", err)
	}

	future := t.TempDir()
	writeFile(t, filepath.Join(future, "go.mod"), "module example.com/future\n\ngo 1.99\n")
	err = directload.Load(directload.Config{ModRoot: future, ModCache: f.modCache}, []string{future}, func(*packages.Package, string) {})
	if !errors.Is(err, directload.ErrUnsupported) {
		t.Fatalf("module newer than GOROOT: expected ErrUnsupported, got %v", err)
	}
}

func TestLoadLeavesGOFLAGSTagsToTheGoCommand(t *testing.T) {
	f := newFixture(t)
	t.Setenv("GOFLAGS", "-trimpath -tags=integration")
	err := directload.Load(directload.Config{ModRoot: f.app, ModCache: f.modCache}, []string{f.app}, func(*packages.Package, string) {})
	if !errors.Is(err, directload.ErrUnsupported) {
		t.Fatalf("expected ErrUnsupported, got %v", err)
	}
}

func TestLoadSkipsCachedPackagesButStillTypeChecksThemForImporters(t *testing.T) {
	f := newFixture(t)
	dirs := []string{f.app, filepath.Join(f.app, "sub")}
	keys := make(map[string]string)
	var mu sync.Mutex
	load := func(cached func(string) bool) []string {
		var visited []string
		err := directload.Load(directload.Config{ModRoot: f.app, CacheDir: f.cache, ModCache: f.modCache, Cached: cached}, dirs, func(pkg *packages.Package, key string) {
			mu.Lock()
			defer mu.Unlock()
			if len(pkg.Errors) > 0 {
				t.Errorf("%s: %v", pkg.PkgPath, pkg.Errors)
			}
			keys[pkg.PkgPath] = key
			visited = append(visited, pkg.PkgPath)
		})
		if err != nil {
			t.Fatal(err)
		}
		return visited
	}

	load(nil)
	subKey := keys["example.com/app/sub"]
	if subKey == "" || keys["example.com/app"] == "" {
		t.Fatalf("expected keys for both packages, got %v", keys)
	}
	visited := load(func(key string) bool { return key == subKey })
	if len(visited) != 1 || visited[0] != "example.com/app" {
		t.Fatalf("expected only the uncached package to be analyzed, got %v", visited)
	}

	writeFile(t, filepath.Join(f.app, "sub", "sub.go"), "package sub\n\nfunc Run() {}\n\nfunc Other() {}\n")
	load(nil)
	if keys["example.com/app/sub"] == subKey {
		t.Fatal("expected the key to change with the file content")
	}
}

func TestLoadKeysTheProjectsPackagesByTheGoVersionOfGoMod(t *testing.T) {
	f := newFixture(t)
	key := func() string {
		var got string
		err := directload.Load(directload.Config{ModRoot: f.app, CacheDir: f.cache, ModCache: f.modCache}, []string{filepath.Join(f.app, "sub")}, func(_ *packages.Package, key string) { got = key })
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	before := key()
	goMod := filepath.Join(f.app, "go.mod")
	data, err := os.ReadFile(goMod)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, goMod, strings.Replace(string(data), "go 1.22", "go 1.21", 1))

	if after := key(); before == "" || after == before {
		t.Fatalf("expected a new key after the go version changed, got %q and %q", before, after)
	}
}

func TestLoadRefusesReplacementsOutsideTheRootAndImportPathsThatClimbOut(t *testing.T) {
	f := newFixture(t)
	writeFile(t, filepath.Join(f.app, "escape", "escape.go"), "package escape\n\nimport \"strings/../../../local\"\n\nvar _ = local.Name\n")
	loaded := make(map[string]*packages.Package)
	var mu sync.Mutex
	err := directload.Load(directload.Config{ModRoot: f.app, Root: f.app, ModCache: f.modCache}, []string{f.app, filepath.Join(f.app, "escape")}, func(pkg *packages.Package, _ string) {
		mu.Lock()
		defer mu.Unlock()
		loaded[pkg.PkgPath] = pkg
	})
	if err != nil {
		t.Fatal(err)
	}

	for path, want := range map[string]string{"example.com/app": "outside the working folder", "example.com/app/escape": "invalid"} {
		pkg := loaded[path]
		if pkg == nil || !pkg.IllTyped || !strings.Contains(fmt.Sprint(pkg.Errors), want) {
			t.Errorf("%s: expected an import error containing %q, got %+v", path, want, pkg)
		}
	}
}

func TestLoadResolvesImportsOfAModulePathWithoutADot(t *testing.T) {
	app := t.TempDir()
	writeFile(t, filepath.Join(app, "go.mod"), "module myapp\n\ngo 1.22\n")
	writeFile(t, filepath.Join(app, "main.go"), "package main\n\nimport (\n\t\"fmt\"\n\n\t\"myapp/lib\"\n)\n\nfunc main() { fmt.Println(lib.Name) }\n")
	writeFile(t, filepath.Join(app, "lib", "lib.go"), "package lib\n\nconst Name = \"lib\"\n")
	var pkg *packages.Package
	err := directload.Load(directload.Config{ModRoot: app, ModCache: t.TempDir()}, []string{app}, func(p *packages.Package, _ string) { pkg = p })
	if err != nil {
		t.Fatal(err)
	}
	if pkg == nil || pkg.IllTyped {
		t.Fatalf("expected myapp to type-check, got %+v", pkg)
	}
}

func TestLoadPrefersAReplacementOfTheRequiredVersion(t *testing.T) {
	f := newFixture(t)
	writeFile(t, filepath.Join(f.modCache, "example.com", "!upper@v2.0.0", "dep.go"), "package dep\n")
	writeFile(t, filepath.Join(f.app, "go.mod"), `module example.com/app

go 1.22

require (
	example.com/Upper v1.0.0
	example.com/local v0.0.0
)

replace example.com/Upper v1.0.0 => example.com/Upper v1.0.0
replace example.com/Upper => example.com/Upper v2.0.0
replace example.com/local => ../local
`)
	loaded := make(map[string]*packages.Package)
	err := directload.Load(directload.Config{ModRoot: f.app, ModCache: f.modCache}, []string{f.app}, func(p *packages.Package, _ string) { loaded[p.PkgPath] = p })
	if err != nil {
		t.Fatal(err)
	}
	if pkg := loaded["example.com/app"]; pkg == nil || pkg.IllTyped {
		t.Fatalf("expected v1.0.0, which has New, to be loaded, got %+v", pkg)
	}
}

func TestLoadFindsAModuleDownloadedAfterARunThatMissedIt(t *testing.T) {
	f := newFixture(t)
	depDir := filepath.Join(f.modCache, "example.com", "!upper@v1.0.0")
	moved := depDir + ".away"
	if err := os.Rename(depDir, moved); err != nil {
		t.Fatal(err)
	}
	if pkg := f.load(t, f.app)["example.com/app"]; pkg == nil || !pkg.IllTyped {
		t.Fatalf("expected an import error while the module is missing, got %+v", pkg)
	}
	if err := os.Rename(moved, depDir); err != nil {
		t.Fatal(err)
	}
	if pkg := f.load(t, f.app)["example.com/app"]; pkg == nil || pkg.IllTyped {
		t.Fatalf("expected the downloaded module to be found, got %+v", pkg)
	}
}
