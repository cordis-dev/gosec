package gosec

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// ListedGoFiles returns the absolute paths of the Go files named in a file of NUL-separated paths
// relative to root. Paths outside root, links, missing files, excluded dirs, testdata dirs (which
// the go command never builds) and, unless tests is set, test files are skipped.
func ListedGoFiles(pathsFile, root string, excludes []*regexp.Regexp, tests bool, logger *log.Logger) ([]string, error) {
	data, err := os.ReadFile(pathsFile) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("read paths file: %w", err)
	}
	// A list split by line breaks would be read as one path and skip every file without a word.
	if !strings.Contains(string(data), "\x00") && strings.ContainsAny(string(data), "\r\n") {
		return nil, fmt.Errorf("paths file %s has line breaks but no NUL separators (list it with git diff --name-only -z)", pathsFile)
	}

	rootDir, err := os.OpenRoot(root)
	if err != nil {
		return nil, fmt.Errorf("open root: %w", err)
	}
	defer rootDir.Close()

	seen := make(map[string]struct{})
	var files []string
	for listed := range strings.SplitSeq(string(data), "\x00") {
		if filepath.Ext(listed) != ".go" || (!tests && strings.HasSuffix(listed, "_test.go")) {
			continue
		}
		if !filepath.IsLocal(listed) {
			logger.Printf("Skipping a listed path outside the root: %s", listed)
			continue
		}

		relPath := filepath.Clean(listed)
		dir := strings.TrimSuffix("/"+filepath.ToSlash(relPath), filepath.Base(relPath))
		if _, ok := seen[relPath]; ok || isExcluded(dir, excludes) || strings.Contains(dir, "/testdata/") {
			continue
		}
		seen[relPath] = struct{}{}

		info, err := rootDir.Lstat(relPath)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, filepath.Join(root, relPath))
	}
	return files, nil
}
