package gosec

import (
	"go/ast"
	"strings"
)

func nolintsGosecComment(c *ast.Comment) bool {
	return nolintsGosec(c.Text)
}

// nolintsGosec reports whether a comment is a golangci-lint directive that turns off every linter or gosec,
// such as `//nolint`, `//nolint:gosec,errcheck // reason` or the older `// nolint: gosec`.
func nolintsGosec(comment string) bool {
	text, ok := strings.CutPrefix(comment, "//")
	if !ok {
		return false
	}
	text, ok = strings.CutPrefix(strings.TrimLeft(text, " \t"), "nolint")
	if !ok {
		return false
	}
	if text == "" || text[0] == ' ' || text[0] == '\t' || strings.HasPrefix(text, "//") {
		return true
	}
	linters, ok := strings.CutPrefix(text, ":")
	if !ok {
		return false
	}
	linters, _, _ = strings.Cut(linters, "//")
	for linter := range strings.SplitSeq(linters, ",") {
		if fields := strings.Fields(linter); len(fields) > 0 && (fields[0] == "gosec" || fields[0] == "all") {
			return true
		}
	}
	return false
}
