package gosec

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"

	"golang.org/x/tools/go/packages"

	"github.com/securego/gosec/v2/issue"
)

func TestSetIssueSpan(t *testing.T) {
	t.Parallel()

	source := "package p\n\nfunc f(to string) {\n\t_ = smtp.SendMail(\"a\", nil, to)\n\tg(1,\n\t\t2)\n\tx := cfg.Value\n\ty := nonce + suffix\n\t_ = h(x) != nil\n\t_ = &tls.Config{MinVersion: v}\n}\n"
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "/src/p.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	pkg := &packages.Package{Fset: fset, Syntax: []*ast.File{file}}
	tokenFile := fset.File(file.Pos())

	for _, test := range []struct {
		name                string
		line, col           int
		wantCol, wantEndCol string
	}{
		{"call at its parenthesis", 4, 19, "6", "33"},
		{"call at its start", 4, 6, "6", "33"},
		{"selector at its start", 7, 7, "7", "16"},
		{"call over several lines", 5, 3, "3", ""},
		{"operand of a binary expression", 8, 7, "7", "12"},
		{"call inside a comparison", 9, 6, "6", "10"},
		{"composite literal at its brace", 10, 17, "7", "32"},
		{"field at its colon", 10, 28, "18", "31"},
	} {
		pos := tokenFile.LineStart(test.line) + token.Pos(test.col-1)
		iss := &issue.Issue{Col: strconv.Itoa(test.col), Pos: pos}
		setIssueSpan(iss, pkg)
		if iss.Col != test.wantCol || iss.EndCol != test.wantEndCol {
			t.Errorf("%s: got column %s to %s, want %s to %s", test.name, iss.Col, iss.EndCol, test.wantCol, test.wantEndCol)
		}
	}

	noPosition := &issue.Issue{Col: "19"}
	setIssueSpan(noPosition, pkg)
	if noPosition.Col != "19" || noPosition.EndCol != "" {
		t.Errorf("no position: got column %s to %s, want 19 to nothing", noPosition.Col, noPosition.EndCol)
	}
}
