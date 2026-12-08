package gosec

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func resetGoVersion(t *testing.T) {
	t.Helper()
	goVersionOnce = sync.Once{}
	t.Cleanup(func() { goVersionOnce = sync.Once{} })
}

func goModuleWithVersion(t *testing.T, version string) string {
	t.Helper()
	dir := t.TempDir()
	writeLoaderFixture(t, filepath.Join(dir, "go.mod"), "module example.com/app\n\ngo "+version+"\n")
	return dir
}

func TestUseModuleGoVersionReadsTheGoDirectiveOfGoMod(t *testing.T) {
	resetGoVersion(t)
	t.Setenv(envGoModVersion, "")
	os.Unsetenv(envGoModVersion)

	useModuleGoVersion(goModuleWithVersion(t, "1.19.3"))

	if major, minor, build := GoVersion(); major != 1 || minor != 19 || build != 3 {
		t.Fatalf("got %d.%d.%d, want 1.19.3", major, minor, build)
	}
}

func TestUseModuleGoVersionLetsGOSECGOVERSIONWin(t *testing.T) {
	resetGoVersion(t)
	t.Setenv(envGoModVersion, "go1.21")

	useModuleGoVersion(goModuleWithVersion(t, "1.19.3"))

	if major, minor, _ := GoVersion(); major != 1 || minor != 21 {
		t.Fatalf("got %d.%d, want 1.21", major, minor)
	}
}
