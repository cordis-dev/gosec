package gosec

import (
	"go/ast"
	"go/token"
	"strconv"

	"golang.org/x/tools/go/ast/astutil"
	"golang.org/x/tools/go/packages"

	"github.com/securego/gosec/v2/issue"
)

// SSA reports a call at its opening parenthesis, so the span widens to the whole call.
func setIssueSpan(iss *issue.Issue, pkg *packages.Package) {
	file := syntaxFileAt(pkg, iss.Pos)
	if file == nil {
		return
	}
	path, _ := astutil.PathEnclosingInterval(file, iss.Pos, iss.Pos)
	node := spanNode(path, iss.Pos)
	if node == nil {
		return
	}
	start, end := pkg.Fset.Position(node.Pos()), pkg.Fset.Position(node.End())
	if start.Line != end.Line {
		return
	}
	iss.Col = strconv.Itoa(start.Column)
	iss.EndCol = strconv.Itoa(end.Column)
}

func syntaxFileAt(pkg *packages.Package, pos token.Pos) *ast.File {
	if !pos.IsValid() {
		return nil
	}
	for _, file := range pkg.Syntax {
		if file.FileStart <= pos && pos < file.FileEnd {
			return file
		}
	}
	return nil
}

func spanNode(path []ast.Node, pos token.Pos) ast.Node {
	if call, ok := path[0].(*ast.CallExpr); ok && call.Lparen == pos {
		return call
	}
	var widest ast.Node
	for _, node := range path {
		if !isOperandChain(node) || node.Pos() != pos {
			break
		}
		widest = node
	}
	return widest
}

// Widening stops at operators, indexing and literals, which hold more than the reported operand.
func isOperandChain(node ast.Node) bool {
	switch node.(type) {
	case *ast.Ident, *ast.SelectorExpr, *ast.CallExpr, *ast.StarExpr, *ast.UnaryExpr:
		return true
	}
	return false
}
