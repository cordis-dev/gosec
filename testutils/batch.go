package testutils

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
)

// SampleResult is the outcome of analyzing a single CodeSample.
type SampleResult struct {
	// Issues found in the sample's files.
	Issues []*issue.Issue
	// Errors reported for the sample's files, such as compile errors.
	Errors []gosec.Error
	// Err is set when the analysis itself failed.
	Err error
}

// AnalyzeSamples analyzes every sample and returns one result per sample, in order.
//
// Loading a package runs the go command, which dominates the time of a sample-driven
// test. Instead of one load per sample, the samples are written to their own folders
// below a single scratch folder in the repository module (so that imports of the
// module's dependencies resolve) and analyzed with one Process call, which loads
// packages in large batches. Samples are grouped by Config because an analyzer holds
// one. setup loads the rules or analyzers under test into each analyzer.
func AnalyzeSamples(samples []CodeSample, setup func(*gosec.Analyzer)) []SampleResult {
	results := make([]SampleResult, len(samples))
	fail := func(err error) []SampleResult {
		for i := range results {
			results[i].Err = err
		}
		return results
	}

	scratch, err := MkScratchDir("samples-")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(scratch)

	dirs := make([]string, len(samples))
	for n, sample := range samples {
		dirs[n] = filepath.Join(scratch, fmt.Sprintf("s%d", n))
		if err := os.Mkdir(dirs[n], 0o755); err != nil {
			return fail(err)
		}
		for i, code := range sample.Code {
			file := filepath.Join(dirs[n], fmt.Sprintf("sample_%d_%d.go", n, i))
			if err := os.WriteFile(file, []byte(code), 0o644); err != nil { // #nosec G306
				return fail(err)
			}
		}
	}

	type group struct {
		config  gosec.Config
		samples []int
	}
	var groups []*group
	for n, sample := range samples {
		var g *group
		for _, candidate := range groups {
			if reflect.DeepEqual(candidate.config, sample.Config) {
				g = candidate
				break
			}
		}
		if g == nil {
			g = &group{config: sample.Config}
			groups = append(groups, g)
		}
		g.samples = append(g.samples, n)
	}

	for _, g := range groups {
		logger, _ := NewLogger()
		analyzer := gosec.NewAnalyzer(gosec.NewConfig(), false, false, false, runtime.GOMAXPROCS(0), logger)
		analyzer.SetConfig(g.config)
		setup(analyzer)

		groupDirs := make([]string, len(g.samples))
		for i, n := range g.samples {
			groupDirs[i] = dirs[n]
		}
		if err := analyzer.Process(nil, groupDirs...); err != nil {
			for _, n := range g.samples {
				results[n].Err = err
			}
			continue
		}
		issues, _, errs := analyzer.Report()

		index := make(map[string]int, len(g.samples)) // folder -> sample
		for _, n := range g.samples {
			index[dirs[n]] = n
		}
		owner := func(path string) (int, bool) {
			for dir, n := range index {
				if hasPathPrefix(path, dir) {
					return n, true
				}
			}
			return 0, false
		}
		for _, is := range issues {
			if n, ok := owner(is.File); ok {
				results[n].Issues = append(results[n].Issues, is)
			}
		}
		for file, list := range errs {
			if n, ok := owner(file); ok {
				results[n].Errors = append(results[n].Errors, list...)
				continue
			}
			// Package level errors are not tied to a file, but name the files they come from.
			for _, e := range list {
				for dir, n := range index {
					if strings.Contains(strings.ToLower(e.Err), strings.ToLower(dir+string(os.PathSeparator))) {
						results[n].Errors = append(results[n].Errors, e)
						break
					}
				}
			}
		}
	}
	return results
}

// hasPathPrefix reports whether path is inside dir, ignoring case because
// Windows drive letters and folder names are reported with different casing.
func hasPathPrefix(path, dir string) bool {
	path, dir = filepath.Clean(path), filepath.Clean(dir)+string(os.PathSeparator)
	return len(path) > len(dir) && strings.EqualFold(path[:len(dir)], dir)
}

// MkScratchDir creates a folder for generated sources. It is placed below
// testutils/testdata in the module of the working directory, so that imports of
// the module's dependencies resolve and the sources are analyzed as part of that
// module. Go tools skip folders called testdata, which keeps a folder left behind
// by a crash out of ./... patterns. Without a module it is a temporary folder.
func MkScratchDir(prefix string) (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	modRoot := gosec.FindModuleRoot(wd)
	if modRoot == "" {
		return os.MkdirTemp("", prefix)
	}
	parent := filepath.Join(modRoot, "testutils", "testdata")
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", err
	}
	return os.MkdirTemp(parent, prefix)
}
