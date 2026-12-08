package rules

import (
	"go/ast"
	"go/types"
	"testing"

	"github.com/securego/gosec/v2"
)

func TestImplicitAliasingFollowsEachFilesGoVersion(t *testing.T) {
	t.Parallel()

	file := &ast.File{}
	for fileVersion, perIteration := range map[string]bool{"go1.21": false, "go1.22": true, "go1.25": true} {
		c := &gosec.Context{Root: file, Info: &types.Info{FileVersions: map[*ast.File]string{file: fileVersion}}}
		if got := loopVarsPerIteration(c); got != perIteration {
			t.Errorf("loopVarsPerIteration for %s = %v, want %v", fileVersion, got, perIteration)
		}
	}
}
