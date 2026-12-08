// Package relpath turns issue file paths into paths relative to the scanned root folders.
package relpath

import "path/filepath"

// Under returns file relative to the most specific root path that holds it, with forward slashes,
// or "" when no root path holds it. Separators follow the OS, so Windows paths match too.
func Under(rootPaths []string, file string) string {
	var rel string
	longest := -1
	for _, rootPath := range rootPaths {
		root := filepath.Clean(rootPath)
		r, err := filepath.Rel(root, file)
		if err != nil || r == "." || !filepath.IsLocal(r) {
			continue
		}
		if len(root) > longest {
			longest = len(root)
			rel = filepath.ToSlash(r)
		}
	}
	return rel
}
