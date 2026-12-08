package directload

import (
	"errors"
	"fmt"
	"go/build"
	"go/version"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

// ErrUnsupported means the module needs the go command to be loaded correctly.
var ErrUnsupported = errors.New("module layout needs the go command")

// sourceModule is a module whose packages are loaded from dir. id is "path@version" for an immutable module cache copy, and "" for code that can change in place.
type sourceModule struct {
	path    string
	id      string
	dir     string
	outside bool
}

type resolver struct {
	goroot    string
	gorootID  string
	main      *sourceModule
	mainGo    string
	modules   []*sourceModule
	vendorDir string
}

func newResolver(modRoot, modCache, root string) (*resolver, error) {
	if gowork := goEnv("GOWORK"); gowork != "off" && (gowork != "" || FindUp(modRoot, "go.work") != "") {
		return nil, fmt.Errorf("%w: go.work", ErrUnsupported)
	}
	modFlag := ""
	for _, flag := range strings.Fields(goEnv("GOFLAGS")) {
		name, value, _ := strings.Cut(strings.TrimLeft(flag, "-"), "=")
		switch name {
		case "tags", "modfile":
			return nil, fmt.Errorf("%w: GOFLAGS sets -%s", ErrUnsupported, name)
		case "mod":
			modFlag = value
		}
	}
	data, err := os.ReadFile(filepath.Join(modRoot, "go.mod")) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	f, err := modfile.Parse("go.mod", data, nil)
	if err != nil || f.Module == nil {
		return nil, fmt.Errorf("%w: unreadable go.mod", ErrUnsupported)
	}
	if f.Go == nil || version.Compare("go"+f.Go.Version, "go1.17") < 0 {
		return nil, fmt.Errorf("%w: go.mod before go 1.17 does not list every module", ErrUnsupported)
	}

	goroot, err := findGOROOT()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	gorootID := gorootVersion(goroot)
	// The go command would switch to a newer toolchain, whose standard library this one may lack.
	need := "go" + f.Go.Version
	if f.Toolchain != nil && version.Compare(f.Toolchain.Name, need) > 0 {
		need = f.Toolchain.Name
	}
	if version.IsValid(gorootID) && version.Compare(gorootID, need) < 0 {
		return nil, fmt.Errorf("%w: GOROOT has %s, the module needs %s", ErrUnsupported, gorootID, need)
	}
	r := &resolver{
		goroot:   goroot,
		gorootID: gorootID,
		main:     &sourceModule{path: f.Module.Mod.Path, dir: modRoot},
		mainGo:   "go" + f.Go.Version,
	}
	r.modules = append(r.modules, r.main)

	if fi, err := os.Stat(filepath.Join(modRoot, "vendor", "modules.txt")); err == nil && !fi.IsDir() && (modFlag == "" || modFlag == "vendor") {
		r.vendorDir = filepath.Join(modRoot, "vendor")
		return r, nil
	}

	for _, req := range f.Require {
		m, err := requiredModule(f, req.Mod, modRoot, modCache, root)
		if err != nil {
			return nil, err
		}
		r.modules = append(r.modules, m)
	}
	return r, nil
}

func requiredModule(f *modfile.File, mod module.Version, modRoot, modCache, root string) (*sourceModule, error) {
	// As in the go command, a replacement of this exact version wins over one of every version.
	target, exact := mod, false
	for _, rep := range f.Replace {
		if rep.Old.Path != mod.Path {
			continue
		}
		if rep.Old.Version == mod.Version {
			target, exact = rep.New, true
		} else if rep.Old.Version == "" && !exact {
			target = rep.New
		}
	}
	if target.Version == "" {
		dir := target.Path
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(modRoot, dir)
		}
		return &sourceModule{path: mod.Path, dir: dir, outside: root != "" && !IsWithin(root, dir)}, nil
	}
	escapedPath, err := module.EscapePath(target.Path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	escapedVersion, err := module.EscapeVersion(target.Version)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupported, err)
	}
	return &sourceModule{
		path: mod.Path,
		id:   target.Path + "@" + target.Version,
		dir:  filepath.Join(modCache, filepath.FromSlash(escapedPath)+"@"+escapedVersion),
	}, nil
}

type location struct {
	path   string
	dir    string
	std    bool
	module *sourceModule
}

func (r *resolver) resolve(importPath string, fromStd bool) (location, error) {
	if err := module.CheckImportPath(importPath); err != nil {
		return location{}, err
	}
	var best *sourceModule
	for _, m := range r.modules {
		if (importPath == m.path || strings.HasPrefix(importPath, m.path+"/")) && (best == nil || len(m.path) > len(best.path)) {
			best = m
		}
	}

	// A path without a dot in its first element belongs to the standard library, unless only a module (such as `module myapp`) provides it.
	first, _, _ := strings.Cut(importPath, "/")
	if !strings.Contains(first, ".") {
		dir := filepath.Join(r.goroot, "src", filepath.FromSlash(importPath))
		if fromStd || best == nil && !r.vendored(importPath) || isDir(dir) {
			return location{path: importPath, dir: dir, std: true}, nil
		}
	} else if fromStd {
		vendored := "vendor/" + importPath
		return location{path: vendored, dir: filepath.Join(r.goroot, "src", filepath.FromSlash(vendored)), std: true}, nil
	}

	if best != nil && best.outside {
		return location{}, fmt.Errorf("module %s is replaced by a folder outside the working folder", best.path)
	}
	if best != nil {
		rel := strings.TrimPrefix(strings.TrimPrefix(importPath, best.path), "/")
		return location{path: importPath, dir: filepath.Join(best.dir, filepath.FromSlash(rel)), module: best}, nil
	}
	if r.vendorDir != "" {
		return location{path: importPath, dir: filepath.Join(r.vendorDir, filepath.FromSlash(importPath)), module: &sourceModule{path: importPath}}, nil
	}
	return location{}, fmt.Errorf("no required module provides package %s", importPath)
}

// vendored reports whether the vendor folder holds importPath.
func (r *resolver) vendored(importPath string) bool {
	return r.vendorDir != "" && isDir(filepath.Join(r.vendorDir, filepath.FromSlash(importPath)))
}

func (r *resolver) rootPath(dir string) (string, error) {
	rel, err := filepath.Rel(r.main.dir, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return "", fmt.Errorf("%s is outside module %s", dir, r.main.dir)
	}
	if rel == "." {
		return r.main.path, nil
	}
	return r.main.path + "/" + filepath.ToSlash(rel), nil
}

// IsWithin reports whether dir is root or a folder below it.
func IsWithin(root, dir string) bool {
	rel, err := filepath.Rel(root, dir)
	return err == nil && filepath.IsLocal(rel)
}

func isDir(dir string) bool {
	fi, err := os.Stat(dir)
	return err == nil && fi.IsDir()
}

// FindUp returns the closest folder, dir or one above it, that holds a file called name, or "" if none does.
func FindUp(dir, name string) string {
	for {
		if fi, err := os.Stat(filepath.Join(dir, name)); err == nil && !fi.IsDir() {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return ""
		}
		dir = parent
	}
}

// findGOROOT runs at most once, since the go env fallback starts a process.
var findGOROOT = sync.OnceValues(func() (string, error) {
	if goroot := os.Getenv("GOROOT"); goroot != "" {
		return goroot, nil
	}
	if build.Default.GOROOT != "" && isDir(filepath.Join(build.Default.GOROOT, "src")) {
		return build.Default.GOROOT, nil
	}
	out, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		return "", fmt.Errorf("find GOROOT: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
})

// releaseTags returns the go1.N build tags that the go command of goVersion satisfies, or nil for a version it cannot read.
func releaseTags(goVersion string) []string {
	minor, err := strconv.Atoi(strings.TrimPrefix(version.Lang(goVersion), "go1."))
	if err != nil || minor < 1 {
		return nil
	}
	tags := make([]string, minor)
	for i := range tags {
		tags[i] = "go1." + strconv.Itoa(i+1)
	}
	return tags
}

func gorootVersion(goroot string) string {
	data, err := os.ReadFile(filepath.Join(goroot, "VERSION")) // #nosec G304
	if err != nil {
		return goroot
	}
	version, _, _ := strings.Cut(string(data), "\n")
	return version
}

func defaultModCache() string {
	if dir := goEnv("GOMODCACHE"); dir != "" {
		return dir
	}
	gopath := goEnv("GOPATH")
	if gopath == "" {
		gopath = build.Default.GOPATH
	}
	if before, _, ok := strings.Cut(gopath, string(filepath.ListSeparator)); ok {
		gopath = before
	}
	return filepath.Join(gopath, "pkg", "mod")
}

// targetContext is build.Default with the GOOS, GOARCH and CGO_ENABLED the go command would use, which may come from `go env -w`.
func targetContext() build.Context {
	ctx := build.Default
	if v := goEnv("GOOS"); v != "" {
		ctx.GOOS = v
	}
	if v := goEnv("GOARCH"); v != "" {
		ctx.GOARCH = v
	}
	if v := goEnv("CGO_ENABLED"); v != "" {
		ctx.CgoEnabled = v == "1"
	} else if ctx.GOOS != build.Default.GOOS || ctx.GOARCH != build.Default.GOARCH {
		// As the go command does, cgo is off by default when cross-compiling.
		ctx.CgoEnabled = false
	}
	return ctx
}

// goEnv returns a go setting as the go command reads it: from the environment, else from the file `go env -w` writes.
func goEnv(key string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return goEnvFile()[key]
}

var goEnvFile = sync.OnceValue(func() map[string]string {
	path := os.Getenv("GOENV")
	if path == "off" {
		return nil
	}
	if path == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return nil
		}
		path = filepath.Join(dir, "go", "env")
	}
	data, err := os.ReadFile(path) // #nosec G304
	if err != nil {
		return nil
	}
	vars := make(map[string]string)
	for line := range strings.Lines(string(data)) {
		if key, value, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			vars[key] = value
		}
	}
	return vars
})
