// Package directload type-checks the packages of a module without running the go command.
package directload

import (
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/scanner"
	"go/token"
	"go/types"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/tools/go/packages"

	"github.com/securego/gosec/v2/internal/gcimporter"
)

type Config struct {
	ModRoot     string
	BuildTags   []string
	Concurrency int
	CacheDir    string
	ModCache    string
	Root        string
	Salt        string
	Cached      func(key string) bool
	Logf        func(format string, args ...any)
}

type node struct {
	location
	root    bool
	name    string
	files   []string
	imports map[string]*node
	err     error

	contentHash string
	key         string
	analyze     bool

	once  sync.Once
	types *types.Package
}

type loader struct {
	cfg      Config
	resolver *resolver
	fset     *token.FileSet
	sizes    types.Sizes
	rootCtx  build.Context
	depCtx   build.Context

	mu      sync.Mutex
	nodes   map[string]*node
	bundles map[string]*listingBundle // by module version id
	wg      sync.WaitGroup
	sem     chan struct{}
	cpu     chan struct{}

	onPackage func(pkg *packages.Package, key string)

	imported atomic.Int32
	checked  atomic.Int32
}

// Load type-checks the packages in dirs, which must all belong to the module at cfg.ModRoot,
// and calls visit with each one and its cache key as soon as it is ready. visit may be called concurrently.
// With a cache, packages whose key cfg.Cached accepts are not analyzed and are type-checked only when another needs them.
func Load(cfg Config, dirs []string, visit func(pkg *packages.Package, key string)) error {
	if cfg.Concurrency < 1 {
		cfg.Concurrency = 1
	}
	if cfg.ModCache == "" {
		cfg.ModCache = defaultModCache()
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	r, err := newResolver(cfg.ModRoot, cfg.ModCache, cfg.Root)
	if err != nil {
		return err
	}

	ld := &loader{
		cfg:      cfg,
		resolver: r,
		fset:     token.NewFileSet(),
		nodes:    make(map[string]*node),
		bundles:  make(map[string]*listingBundle),
		sem:      make(chan struct{}, max(32, 4*cfg.Concurrency)),
		cpu:      make(chan struct{}, cfg.Concurrency),

		onPackage: visit,
	}
	ld.rootCtx = targetContext()
	ld.sizes = types.SizesFor("gc", ld.rootCtx.GOARCH)
	ld.rootCtx.GOROOT = r.goroot
	// Files are chosen for the Go in GOROOT, which may differ from the one gosec was built with.
	if tags := releaseTags(r.gorootID); tags != nil {
		ld.rootCtx.ReleaseTags = tags
	}
	ld.rootCtx.BuildTags = cfg.BuildTags
	// ImportDir resolves symlinks of every folder to find a GOPATH import path that is never used here.
	ld.rootCtx.HasSubdir = func(string, string) (string, bool) { return "", false }
	ld.depCtx = ld.rootCtx
	ld.depCtx.CgoEnabled = false

	start := time.Now()
	var roots []*node
	for _, dir := range dirs {
		path, err := r.rootPath(dir)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrUnsupported, err)
		}
		if _, ok := ld.nodes[path]; !ok {
			n := &node{location: location{path: path, dir: dir, module: r.main}, root: true, imports: make(map[string]*node)}
			ld.nodes[path] = n
			roots = append(roots, n)
		}
	}
	for _, root := range roots {
		ld.wg.Add(1)
		go ld.list(root)
	}
	ld.wg.Wait()
	cfg.Logf("directload: listed %d packages in %v", len(ld.nodes), time.Since(start))
	saved := make(chan struct{})
	go func() {
		defer close(saved)
		ld.writeBundles()
	}()
	defer func() { <-saved }()

	start = time.Now()
	if err := ld.computeKeys(roots); err != nil {
		return err
	}
	analyzed := ld.markAnalyzed(roots)
	cfg.Logf("directload: %d of %d packages need analysis, keyed in %v", analyzed, len(roots), time.Since(start))

	start = time.Now()
	var wg sync.WaitGroup
	for _, root := range roots {
		if root.analyze {
			wg.Go(func() { ld.ensure(root) })
		}
	}
	wg.Wait()
	cfg.Logf("directload: %d types from cache, %d from source, analyzed in %v", ld.imported.Load(), ld.checked.Load(), time.Since(start))
	return nil
}

func (ld *loader) add(loc location) *node {
	ld.mu.Lock()
	defer ld.mu.Unlock()
	if n, ok := ld.nodes[loc.path]; ok {
		return n
	}
	n := &node{location: loc, imports: make(map[string]*node)}
	ld.nodes[loc.path] = n
	ld.wg.Add(1)
	go ld.list(n)
	return n
}

func (ld *loader) list(n *node) {
	defer ld.wg.Done()
	b, rel := ld.bundleFor(n)
	var l listing
	ok := false
	if b != nil {
		l, ok = b.get(rel)
	}
	if !ok {
		ld.sem <- struct{}{}
		l = ld.importDir(n)
		<-ld.sem
		// A failed listing is not saved, so a module downloaded later is found by the next run.
		if b != nil && l.Err == "" {
			b.put(rel, l)
		}
	}

	if l.Err != "" {
		n.err = errors.New(l.Err)
	}
	n.name = l.Name
	for _, f := range l.Files {
		n.files = append(n.files, filepath.Join(n.dir, f))
	}
	if ld.cfg.CacheDir != "" && n.err == nil && n.module != nil && n.module.id == "" {
		ld.sem <- struct{}{}
		n.contentHash = hashFiles(n.files)
		<-ld.sem
	}
	for _, imp := range l.Imports {
		loc, err := ld.resolver.resolve(imp, n.std)
		if err != nil {
			n.imports[imp] = &node{location: location{path: imp}, err: err}
			continue
		}
		n.imports[imp] = ld.add(loc)
	}
}

func (ld *loader) importDir(n *node) listing {
	ctx := &ld.depCtx
	if n.root {
		ctx = &ld.rootCtx
	}
	bp, err := ctx.ImportDir(n.dir, 0)
	var l listing
	if err != nil {
		l.Err = err.Error()
	}
	if bp == nil {
		return l
	}
	l.Name = bp.Name
	l.Files = append(l.Files, bp.GoFiles...)
	if n.root {
		l.Files = append(l.Files, bp.CgoFiles...)
	}
	for _, imp := range bp.Imports {
		if imp != "C" && imp != "unsafe" {
			l.Imports = append(l.Imports, imp)
		}
	}
	return l
}

func (ld *loader) computeKeys(roots []*node) error {
	const (
		visiting = 1
		visited  = 2
	)
	state := make(map[*node]int)
	var visit func(n *node) error
	visit = func(n *node) error {
		switch state[n] {
		case visiting:
			return fmt.Errorf("%w: import cycle through %s", ErrUnsupported, n.path)
		case visited:
			return nil
		}
		state[n] = visiting
		deps := make([]string, 0, len(n.imports))
		origin := ld.versionID(n)
		if origin == "" && n.contentHash != "" {
			origin = n.contentHash + " go " + ld.resolver.mainGo
		}
		cacheable := n.err == nil && origin != ""
		for _, dep := range n.imports {
			if err := visit(dep); err != nil {
				return err
			}
			deps = append(deps, dep.key)
			if dep.key == "" {
				cacheable = false
			}
		}
		state[n] = visited
		if !cacheable || ld.cfg.CacheDir == "" {
			return nil
		}
		slices.Sort(deps)
		n.key = ld.hashKey(append([]string{"types", n.path, origin}, deps...)...)
		return nil
	}
	for _, root := range roots {
		if err := visit(root); err != nil {
			return err
		}
	}
	return nil
}

// versionID names the standard library or module version that n belongs to, or is "" when n's code can change in place.
func (ld *loader) versionID(n *node) string {
	switch {
	case n.std:
		return "std " + ld.resolver.gorootID
	case n.module != nil:
		return n.module.id
	}
	return ""
}

func (ld *loader) markAnalyzed(roots []*node) int {
	var wg sync.WaitGroup
	for _, root := range roots {
		root.analyze = true
		if root.key == "" || ld.cfg.Cached == nil {
			continue
		}
		wg.Go(func() {
			ld.sem <- struct{}{}
			defer func() { <-ld.sem }()
			root.analyze = !ld.cfg.Cached(root.key)
		})
	}
	wg.Wait()
	analyzed := 0
	for _, root := range roots {
		if root.analyze {
			analyzed++
		}
	}
	return analyzed
}

func (ld *loader) ensure(n *node) {
	n.once.Do(func() {
		if !n.analyze && n.err != nil && len(n.files) == 0 {
			return
		}
		if !n.analyze && n.key != "" {
			if pkg, err := ld.importShallow(n); err == nil {
				n.types = pkg
				ld.imported.Add(1)
				return
			}
			_ = os.Remove(ld.cachePath(n.key))
		}
		ld.ensureAll(slices.Collect(maps.Values(n.imports)))
		ld.cpu <- struct{}{}
		defer func() { <-ld.cpu }()
		ld.check(n)
		ld.checked.Add(1)
	})
}

func (ld *loader) ensureAll(deps []*node) {
	var wg sync.WaitGroup
	for _, dep := range deps {
		wg.Go(func() { ld.ensure(dep) })
	}
	wg.Wait()
}

func (ld *loader) importShallow(n *node) (*types.Package, error) {
	ld.cpu <- struct{}{}
	data, err := ld.readExport(n.key)
	<-ld.cpu
	if err != nil {
		return nil, err
	}
	return ld.decodeShallow(n, data, ld.ensureAll)
}

// decodeShallow builds n's types from its export data, after ensure has loaded the packages that data refers to.
func (ld *loader) decodeShallow(n *node, data []byte, ensure func([]*node)) (*types.Package, error) {
	this := types.NewPackage(n.path, n.name)
	getPackages := func(items []gcimporter.GetPackagesItem) error {
		deps := make([]*node, len(items))
		need := make([]*node, 0, len(items))
		ld.mu.Lock()
		for i, item := range items {
			if item.Path == n.path {
				continue
			}
			deps[i] = ld.nodes[item.Path]
			if deps[i] == nil {
				ld.mu.Unlock()
				return fmt.Errorf("cached type data of %s refers to unknown package %s", n.path, item.Path)
			}
			need = append(need, deps[i])
		}
		ld.mu.Unlock()
		ensure(need)
		for i, item := range items {
			if deps[i] == nil {
				items[i].Pkg = this
				continue
			}
			if deps[i].types == nil || deps[i].types.Name() != item.Name {
				return fmt.Errorf("cached type data of %s refers to unavailable package %s", n.path, item.Path)
			}
			items[i].Pkg = deps[i].types
		}
		return nil
	}
	var reportErr error
	pkg, err := gcimporter.IImportShallow(ld.fset, getPackages, data, n.path, func(format string, args ...any) {
		reportErr = fmt.Errorf(format, args...)
	})
	if err == nil {
		err = reportErr
	}
	return pkg, err
}

func (ld *loader) check(n *node) {
	var errs []packages.Error
	addError := func(err error) {
		var typeErr types.Error
		if errors.As(err, &typeErr) {
			errs = append(errs, packages.Error{Pos: typeErr.Fset.Position(typeErr.Pos).String(), Msg: typeErr.Msg, Kind: packages.TypeError})
			return
		}
		errs = append(errs, packages.Error{Pos: "-", Msg: err.Error(), Kind: packages.ListError})
	}
	if n.err != nil {
		addError(n.err)
	}

	mode := parser.SkipObjectResolution
	if n.analyze {
		mode = parser.AllErrors | parser.ParseComments
	}
	files := make([]*ast.File, 0, len(n.files))
	for _, filename := range n.files {
		f, err := parser.ParseFile(ld.fset, filename, nil, mode)
		if f != nil {
			files = append(files, f)
		}
		if err != nil {
			var list scanner.ErrorList
			if errors.As(err, &list) {
				for _, e := range list {
					errs = append(errs, packages.Error{Pos: e.Pos.String(), Msg: e.Msg, Kind: packages.ParseError})
				}
			} else {
				addError(err)
			}
		}
	}

	conf := &types.Config{
		Importer:         importerFunc(n.importType),
		IgnoreFuncBodies: !n.analyze,
		// Deliberate: cgo files of scanned packages are type-checked without the cgo tool, so no C compiler or go list is needed and the AST rules still see them.
		// C.x expressions get no type, so SSA building fails and the SSA analyzers skip these packages; do not fall back to go list or drop FakeImportC to fix that.
		FakeImportC: n.root,
		Sizes:       ld.sizes,
		Error:       addError,
	}
	var info *types.Info
	if n.analyze {
		conf.GoVersion = ld.resolver.mainGo
		info = &types.Info{
			Types:        make(map[ast.Expr]types.TypeAndValue),
			Defs:         make(map[*ast.Ident]types.Object),
			Uses:         make(map[*ast.Ident]types.Object),
			Implicits:    make(map[ast.Node]types.Object),
			Instances:    make(map[*ast.Ident]types.Instance),
			Scopes:       make(map[ast.Node]*types.Scope),
			Selections:   make(map[*ast.SelectorExpr]*types.Selection),
			FileVersions: make(map[*ast.File]string),
		}
	}
	pkg := types.NewPackage(n.path, n.name)
	_ = types.NewChecker(conf, ld.fset, pkg, info).Files(files)
	n.types = pkg

	// Export data is needed to fill the cache, and for a dependency to be compacted below.
	var data []byte
	if len(errs) == 0 {
		write := n.key != "" && !ld.cacheExists(n.key)
		if write || !n.analyze {
			if exported, err := gcimporter.IExportShallow(ld.fset, pkg, func(string, ...any) {}); err == nil {
				data = exported
				if write {
					ld.writeExport(n.key, data)
				}
			}
		}
	}
	if n.analyze {
		ld.emit(n, files, info, errs)
		return
	}
	if data == nil {
		return
	}
	// A dependency keeps only its exported API, as from the cache, so its syntax, unexported objects and line tables are freed.
	if compact, err := ld.decodeShallow(n, data, func([]*node) {}); err == nil {
		n.types = compact
		for _, f := range files {
			ld.fset.RemoveFile(ld.fset.File(f.FileStart))
		}
	}
}

func (ld *loader) emit(n *node, files []*ast.File, info *types.Info, errs []packages.Error) {
	ld.onPackage(&packages.Package{
		ID:              n.path,
		Name:            n.name,
		PkgPath:         n.path,
		GoFiles:         n.files,
		CompiledGoFiles: n.files,
		Errors:          errs,
		Fset:            ld.fset,
		Syntax:          files,
		Types:           n.types,
		TypesInfo:       info,
		TypesSizes:      ld.sizes,
		IllTyped:        len(errs) > 0,
	}, n.key)
}

func (n *node) importType(path string) (*types.Package, error) {
	if path == "unsafe" {
		return types.Unsafe, nil
	}
	dep := n.imports[path]
	switch {
	case dep == nil:
		return nil, fmt.Errorf("no metadata for %s", path)
	case dep.types == nil && dep.err != nil:
		return nil, dep.err
	case dep.types == nil:
		return nil, fmt.Errorf("no type information for %s", path)
	}
	return dep.types, nil
}

type importerFunc func(path string) (*types.Package, error)

func (f importerFunc) Import(path string) (*types.Package, error) { return f(path) }
