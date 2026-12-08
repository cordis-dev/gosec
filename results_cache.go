package gosec

import (
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/securego/gosec/v2/internal/directload"
	"github.com/securego/gosec/v2/issue"
)

type cachedResult struct {
	Issues []issue.Issue
	Stats  Metrics
	Errors map[string][]Error
}

var executableHash = sync.OnceValue(func() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe) // #nosec G304
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
})

// resultSalt covers everything besides the package's code that changes its issues: the gosec build and its settings.
func (gosec *Analyzer) resultSalt(exeHash string) (string, error) {
	config, err := json.Marshal(gosec.config)
	if err != nil {
		return "", err
	}
	analyzerNames := make([]string, 0, len(gosec.analyzerSet.Analyzers))
	for _, a := range gosec.analyzerSet.Analyzers {
		analyzerNames = append(analyzerNames, a.Name)
	}
	slices.Sort(analyzerNames)

	if exeHash == "" {
		return "", errors.New("cannot read the gosec binary to tell its version apart")
	}
	h := sha256.New()
	fmt.Fprintln(h, "gosec-results-1", exeHash)
	fmt.Fprintln(h, string(config))
	fmt.Fprintln(h, slices.Sorted(maps.Keys(gosec.ruleBuilders)), gosec.ruleSuppressed)
	fmt.Fprintln(h, analyzerNames, gosec.analyzerSet.AnalyzerSuppressedMap)
	fmt.Fprintln(h, gosec.tests, gosec.excludeGenerated, gosec.trackSuppressions, gosec.ignoreNosec, gosec.showIgnored)
	major, minor, build := GoVersion()
	fmt.Fprintln(h, major, minor, build)
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (gosec *Analyzer) resultPath(salt, pkgKey string) string {
	sum := sha256.Sum256([]byte(salt + "\n" + pkgKey))
	key := hex.EncodeToString(sum[:])
	return directload.CacheFile(gosec.directLoadCache, directload.ResultsFolder, key)
}

func (gosec *Analyzer) readResult(modRoot, salt, pkgKey string) (*packageResult, bool) {
	var cached cachedResult
	if !directload.ReadCache(gosec.resultPath(salt, pkgKey), &cached) {
		return nil, false
	}

	r := newPackageResult()
	*r.stats = cached.Stats
	for i := range cached.Issues {
		cached.Issues[i].File = fromModulePath(modRoot, cached.Issues[i].File)
		r.issues = append(r.issues, &cached.Issues[i])
	}
	for file, errs := range cached.Errors {
		r.errors[fromModulePath(modRoot, file)] = errs
	}
	return r, true
}

func (gosec *Analyzer) writeResult(modRoot, salt, pkgKey string, r *packageResult) {
	cached := cachedResult{Stats: *r.stats, Errors: make(map[string][]Error, len(r.errors))}
	for _, i := range r.issues {
		copied := *i
		copied.File = toModulePath(modRoot, i.File)
		cached.Issues = append(cached.Issues, copied)
	}
	for file, errs := range r.errors {
		cached.Errors[toModulePath(modRoot, file)] = errs
	}
	directload.WriteAtomic(gosec.resultPath(salt, pkgKey), func(w io.Writer) error {
		return gob.NewEncoder(w).Encode(cached)
	})
}

// Cached paths are stored relative to the module, so a cache stays valid when the repository is checked out elsewhere.
func toModulePath(modRoot, path string) string {
	if rel, err := filepath.Rel(modRoot, path); err == nil && filepath.IsAbs(path) && filepath.IsLocal(rel) {
		return "module:" + filepath.ToSlash(rel)
	}
	return path
}

func fromModulePath(modRoot, path string) string {
	if rel, ok := strings.CutPrefix(path, "module:"); ok {
		return filepath.Join(modRoot, filepath.FromSlash(rel))
	}
	return path
}
