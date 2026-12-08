package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/securego/gosec/v2/cmd/vflag"
)

func TestRun_NoInputReturnsFailure(t *testing.T) {
	t.Parallel()

	code := runInSubprocess(t, "no-input")
	if code != exitFailure {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitFailure)
	}
}

func TestRun_VersionReturnsSuccess(t *testing.T) {
	t.Parallel()

	code := runInSubprocess(t, "version")
	if code != exitSuccess {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitSuccess)
	}
}

func TestRun_NonexistentPathReturnsFailure(t *testing.T) {
	t.Parallel()

	code := runInSubprocess(t, "nonexistent-path")
	if code != exitFailure {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitFailure)
	}
}

func TestRun_FlagAfterPackageReturnsFailure(t *testing.T) {
	t.Parallel()

	code := runInSubprocess(t, "flag-after-package")
	if code != exitFailure {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitFailure)
	}
}

func TestRun_RecursiveFlagReportsPathsRelativeToWorkingDir(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/demo\n\ngo 1.22\n")
	writeFile(t, filepath.Join(dir, "main.go"), `package main

import "net"

func main() {
	l, _ := net.Listen("tcp", "0.0.0.0:8080")
	_ = l
}
`)
	out := filepath.Join(t.TempDir(), "report.sarif")

	code := runInSubprocess(t, "recursive-sarif", "GOSEC_RUN_DIR="+dir, "GOSEC_RUN_OUT="+out)
	if code != exitFailure {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitFailure)
	}

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("failed to read report: %v", err)
	}
	var report struct {
		Runs []struct {
			Results []struct {
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("failed to parse report: %v", err)
	}
	if len(report.Runs) != 1 || len(report.Runs[0].Results) == 0 {
		t.Fatalf("expected results in the report, got %s", raw)
	}
	for _, result := range report.Runs[0].Results {
		for _, location := range result.Locations {
			if got := location.PhysicalLocation.ArtifactLocation.URI; got != "main.go" {
				t.Fatalf("unexpected artifact URI: got %q want %q", got, "main.go")
			}
		}
	}
}

func TestRun_PathsFileReportsOnlyListedFiles(t *testing.T) {
	t.Parallel()
	assertPathsFileReportsOnlyListedFiles(t)
}

func TestRun_PathsFileWithDirectLoadReportsOnlyListedFiles(t *testing.T) {
	t.Parallel()
	cacheDir := "GOSEC_RUN_CACHE_DIR=" + t.TempDir()
	assertPathsFileReportsOnlyListedFiles(t, cacheDir)
	assertPathsFileReportsOnlyListedFiles(t, cacheDir)
}

func assertPathsFileReportsOnlyListedFiles(t *testing.T, env ...string) {
	t.Helper()
	dir := t.TempDir()
	listener := `package main

import "net"

func %s() {
	l, _ := net.Listen("tcp", "0.0.0.0:8080")
	_ = l
}
`
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/demo\n\ngo 1.22\n")
	writeFile(t, filepath.Join(dir, "main.go"), fmt.Sprintf(listener, "main"))
	writeFile(t, filepath.Join(dir, "other.go"), fmt.Sprintf(listener, "other"))
	pathsFile := filepath.Join(t.TempDir(), "paths.bin")
	writeFile(t, pathsFile, "main.go\x00missing.go\x00")
	out := filepath.Join(t.TempDir(), "report.json")

	code := runInSubprocess(t, "paths-file-json", append(env, "GOSEC_RUN_DIR="+dir, "GOSEC_RUN_OUT="+out, "GOSEC_RUN_PATHS_FILE="+pathsFile)...)
	if code != exitFailure {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitFailure)
	}

	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("failed to read report: %v", err)
	}
	var report struct {
		Issues []struct {
			File string `json:"file"`
		}
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatalf("failed to parse report: %v", err)
	}
	if len(report.Issues) != 1 || filepath.Base(report.Issues[0].File) != "main.go" {
		t.Fatalf("expected one issue in main.go, got %s", raw)
	}
}

func TestRun_PathsFileDropsDirectiveErrorsOfUnlistedFiles(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "go.mod"), "module example.com/demo\n\ngo 1.22\n")
	writeFile(t, filepath.Join(dir, "main.go"), "package main\n\nfunc main() {}\n")
	writeFile(t, filepath.Join(dir, "old.go"), "package main\n\nimport \"os/exec\"\n\nfunc old() { _ = exec.Command(\"sh\") } // #nosec\n")
	pathsFile := filepath.Join(t.TempDir(), "paths.bin")
	writeFile(t, pathsFile, "main.go\x00")
	out := filepath.Join(t.TempDir(), "report.json")

	code := runInSubprocess(t, "paths-file-json", "GOSEC_RUN_DIR="+dir, "GOSEC_RUN_OUT="+out, "GOSEC_RUN_PATHS_FILE="+pathsFile, "GOSEC_RUN_REQUIRE_RULES=1")
	if code != exitSuccess {
		raw, _ := os.ReadFile(out)
		t.Fatalf("unexpected exit code: got %d want %d, report: %s", code, exitSuccess, raw)
	}
}

func TestRun_PathsFileWithoutGoFilesReturnsSuccess(t *testing.T) {
	t.Parallel()

	pathsFile := filepath.Join(t.TempDir(), "paths.bin")
	writeFile(t, pathsFile, "README.md\x00")

	code := runInSubprocess(t, "paths-file-json", "GOSEC_RUN_DIR="+t.TempDir(), "GOSEC_RUN_OUT="+filepath.Join(t.TempDir(), "report.json"), "GOSEC_RUN_PATHS_FILE="+pathsFile)
	if code != exitSuccess {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitSuccess)
	}
}

func TestRun_PathsFileWithPackagesReturnsFailure(t *testing.T) {
	t.Parallel()

	code := runInSubprocess(t, "paths-file-with-package")
	if code != exitFailure {
		t.Fatalf("unexpected exit code: got %d want %d", code, exitFailure)
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("failed to write %s: %v", path, err)
	}
}

func runInSubprocess(t *testing.T, scenario string, env ...string) int {
	t.Helper()

	executable, err := os.Executable()
	if err != nil {
		t.Fatalf("failed to resolve test executable: %v", err)
	}

	cmd := exec.Command(executable, "-test.run=^TestRunHelperProcess$")
	cmd.Env = append(os.Environ(), "GOSEC_RUN_HELPER=1", "GOSEC_RUN_SCENARIO="+scenario)
	cmd.Env = append(cmd.Env, env...)

	err = cmd.Run()
	if err == nil {
		return 0
	}

	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("failed to run helper process: %v", err)
	}

	return exitErr.ExitCode()
}

func TestRunHelperProcess(t *testing.T) {
	_ = t

	if os.Getenv("GOSEC_RUN_HELPER") != "1" {
		return
	}

	scenario := os.Getenv("GOSEC_RUN_SCENARIO")

	flag.CommandLine = flag.NewFlagSet("gosec-helper", flag.ContinueOnError)
	os.Args = []string{"gosec"}

	*flagIgnoreNoSec = false
	*flagShowIgnored = false
	*flagAlternativeNoSec = ""
	*flagEnableAudit = false
	*flagOutput = ""
	*flagConfig = ""
	*flagQuiet = true
	*flagRulesInclude = ""
	flagRulesExclude = vflag.ValidatedFlag{}
	*flagExcludeGenerated = false
	*flagLogfile = ""
	*flagSortIssues = true
	*flagBuildTags = ""
	*flagSeverity = "low"
	*flagConfidence = "low"
	*flagNoFail = false
	*flagScanTests = false
	*flagVersion = false
	*flagStdOut = false
	*flagColor = false
	*flagRecursive = false
	*flagPathsFile = ""
	*flagDirectLoad = false
	*flagCacheDir = ""
	*flagVerbose = ""
	*flagTrackSuppressions = false
	*flagTerse = false
	*flagAiAPIProvider = ""
	*flagAiAPIKey = ""
	*flagAiBaseURL = ""
	*flagAiSkipSSL = false
	flagDirsExclude = nil

	switch scenario {
	case "version":
		*flagVersion = true
	case "nonexistent-path":
		os.Args = []string{"gosec", "/definitely/not/a/path"}
	case "flag-after-package":
		os.Args = []string{"gosec", ".", "-fmt=json"}
	case "recursive-sarif":
		if err := os.Chdir(os.Getenv("GOSEC_RUN_DIR")); err != nil {
			os.Exit(2)
		}
		*flagRecursive = true
		*flagFormat = "sarif"
		*flagOutput = os.Getenv("GOSEC_RUN_OUT")
	case "paths-file-json":
		if err := os.Chdir(os.Getenv("GOSEC_RUN_DIR")); err != nil {
			os.Exit(2)
		}
		*flagPathsFile = os.Getenv("GOSEC_RUN_PATHS_FILE")
		*flagCacheDir = os.Getenv("GOSEC_RUN_CACHE_DIR")
		*flagDirectLoad = *flagCacheDir != ""
		// -quiet exits successfully on an empty issue list before it looks at errors.
		*flagNoSecRequireRules = os.Getenv("GOSEC_RUN_REQUIRE_RULES") != ""
		*flagQuiet = !*flagNoSecRequireRules
		*flagFormat = "json"
		*flagOutput = os.Getenv("GOSEC_RUN_OUT")
	case "paths-file-with-package":
		*flagPathsFile = "paths.bin"
		os.Args = []string{"gosec", "./..."}
	}

	os.Exit(run())
}
