package gosec

import "testing"

func TestNolintsGosec(t *testing.T) {
	t.Parallel()

	for comment, want := range map[string]bool{
		"//nolint":                               true,
		"//nolint // generated":                  true,
		"//nolint:gosec":                         true,
		"//nolint:errcheck,gosec // G304: fixed": true,
		"// nolint: gosec // Test code only":     true,
		"//nolint:all":                           true,
		"//nolint:errcheck":                      false,
		"//nolint:gosecure":                      false,
		"//nolintlint":                           false,
		"// do not nolint:gosec here":            false,
		"/* nolint:gosec */":                     false,
	} {
		if got := nolintsGosec(comment); got != want {
			t.Errorf("nolintsGosec(%q) = %v, want %v", comment, got, want)
		}
	}
}
