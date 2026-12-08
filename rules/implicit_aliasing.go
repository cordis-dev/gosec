package rules

import (
	"go/ast"
	"go/token"
	"go/types"
	"go/version"
	"slices"

	"golang.org/x/tools/go/types/typeutil"

	"github.com/securego/gosec/v2"
	"github.com/securego/gosec/v2/issue"
)

const maxAliasCallDepth = 4

type implicitAliasing struct {
	issue.MetaData
	aliases    map[*types.Var]*ast.BlockStmt
	rightBrace token.Pos
	pkg        *types.Package
	index      *parentIndex
}

// parentIndex maps nodes to their parents, one declaration at a time, indexing only the declarations an escape walk reaches.
type parentIndex struct {
	parents map[ast.Node]ast.Node
	indexed map[ast.Decl]bool
}

type aliasEscape struct {
	*parentIndex
	ctx      *gosec.Context
	visiting map[*types.Var]bool
}

func getIdentExpr(expr ast.Expr) (*ast.Ident, bool) {
	return doGetIdentExpr(expr, false)
}

func doGetIdentExpr(expr ast.Expr, hasSelector bool) (*ast.Ident, bool) {
	switch node := expr.(type) {
	case *ast.Ident:
		return node, hasSelector
	case *ast.SelectorExpr:
		return doGetIdentExpr(node.X, true)
	case *ast.UnaryExpr:
		return doGetIdentExpr(node.X, hasSelector)
	default:
		return nil, false
	}
}

// loopVarsPerIteration reports whether the file is compiled as Go 1.22+, where range loop variables have per-iteration scope
// (https://go.dev/doc/go1.22#language). The file's own version follows its module and build tags, so a nested older module is still checked.
func loopVarsPerIteration(c *gosec.Context) bool {
	if c.Info != nil {
		if v := c.Info.FileVersions[c.Root]; v != "" {
			return version.Compare(v, "go1.22") >= 0
		}
	}
	major, minor, _ := gosec.GoVersion()
	return major == 1 && minor >= 22 || major > 1
}

func (r *implicitAliasing) Match(n ast.Node, c *gosec.Context) (*issue.Issue, error) {
	if loopVarsPerIteration(c) {
		return nil, nil
	}

	switch node := n.(type) {
	case *ast.RangeStmt:
		if valueIdent, ok := node.Value.(*ast.Ident); ok {
			if v, ok := c.Info.ObjectOf(valueIdent).(*types.Var); ok {
				r.aliases[v] = node.Body
				if r.rightBrace < node.Body.Rbrace {
					r.rightBrace = node.Body.Rbrace
				}
			}
		}

	case *ast.UnaryExpr:
		if node.Pos() > r.rightBrace {
			clear(r.aliases)
		}
		if len(r.aliases) == 0 || node.Op != token.AND {
			return nil, nil
		}
		identExpr, hasSelector := getIdentExpr(node.X)
		if identExpr == nil {
			return nil, nil
		}
		v, ok := c.Info.ObjectOf(identExpr).(*types.Var)
		if !ok {
			return nil, nil
		}
		body, aliased := r.aliases[v]
		if !aliased {
			return nil, nil
		}
		if _, isPointer := c.Info.TypeOf(identExpr).(*types.Pointer); hasSelector && isPointer {
			return nil, nil
		}
		if r.escape(c, node).escapes(node, body, 0) {
			return c.NewIssue(n, r.ID(), r.What, r.Severity, r.Confidence), nil
		}
	}

	return nil, nil
}

// escape prepares an escape walk from the node at, indexing the top-level declaration of the current file that holds it.
func (r *implicitAliasing) escape(c *gosec.Context, at ast.Node) *aliasEscape {
	if r.pkg != c.Pkg || r.index == nil {
		r.pkg = c.Pkg
		r.index = &parentIndex{parents: make(map[ast.Node]ast.Node), indexed: make(map[ast.Decl]bool)}
	}
	for _, decl := range c.Root.Decls {
		if decl.Pos() <= at.Pos() && at.Pos() < decl.End() {
			r.index.add(decl)
			break
		}
	}
	return &aliasEscape{parentIndex: r.index, ctx: c, visiting: make(map[*types.Var]bool)}
}

func (x *parentIndex) add(decl ast.Decl) {
	if x.indexed[decl] {
		return
	}
	x.indexed[decl] = true
	var stack []ast.Node
	ast.Inspect(decl, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if len(stack) > 0 {
			x.parents[n] = stack[len(stack)-1]
		}
		stack = append(stack, n)
		return true
	})
}

// escapes reports whether the pointer n, or a closure using it, can still be used after the loop moves on (depth counts callees followed).
func (e *aliasEscape) escapes(n ast.Expr, scope *ast.BlockStmt, depth int) bool {
	if e.flows(n, scope, depth) {
		return true
	}
	for p := e.parents[n]; p != nil && p != scope; p = e.parents[p] {
		if lit, ok := p.(*ast.FuncLit); ok && e.flows(lit, scope, depth) {
			return true
		}
	}
	return false
}

func (e *aliasEscape) flows(n ast.Expr, scope *ast.BlockStmt, depth int) bool {
	for {
		switch p := e.parents[n].(type) {
		case *ast.ParenExpr:
			n = p
		case *ast.CompositeLit:
			n = p
		case *ast.KeyValueExpr:
			if p.Key == n {
				return true // only a map literal has a pointer key; every iteration stores the same one
			}
			if p.Value != n {
				return false
			}
			n = p
		case *ast.UnaryExpr:
			if p.Op != token.AND {
				return false
			}
			n = p
		case *ast.SelectorExpr:
			if p.X == n && e.pointerMethod(p) {
				if call, ok := e.parents[p].(*ast.CallExpr); ok && call.Fun == p {
					return e.callEscapes(call, n, depth)
				}
				n = p // a method value keeps its receiver
				continue
			}
			addr, ok := e.parents[p].(*ast.UnaryExpr)
			if !ok || addr.Op != token.AND {
				return false
			}
			n = addr
		case *ast.StarExpr:
			addr, ok := e.parents[p].(*ast.UnaryExpr)
			if !ok || addr.Op != token.AND {
				return false
			}
			n = addr
		case *ast.IndexExpr:
			if p.Index == n {
				return true // only a map has a pointer key; every iteration uses the same one
			}
			if p.X != n {
				return false
			}
			if _, isSlice := e.ctx.Info.TypeOf(p.X).Underlying().(*types.Slice); !isSlice {
				if addr, ok := e.parents[p].(*ast.UnaryExpr); !ok || addr.Op != token.AND {
					return false
				}
			}
			n = p
		case *ast.CallExpr:
			if tv, ok := e.ctx.Info.Types[p.Fun]; ok && tv.IsType() {
				n = p
				continue
			}
			return e.callEscapes(p, n, depth)
		case *ast.AssignStmt:
			return e.assignEscapes(p, n, scope, depth)
		case *ast.ValueSpec:
			i := slices.Index(p.Values, n)
			if i < 0 || i >= len(p.Names) {
				return false
			}
			v, ok := e.ctx.Info.Defs[p.Names[i]].(*types.Var)
			return ok && e.varEscapes(v, scope, depth)
		case *ast.RangeStmt:
			v, ok := e.ctx.Info.ObjectOf(rangeValue(p)).(*types.Var)
			if p.X != n || !ok {
				return false
			}
			if v.Pos() < scope.Pos() || v.Pos() >= scope.End() {
				return true
			}
			return e.varEscapes(v, scope, depth)
		case *ast.SendStmt:
			return p.Value == n
		case *ast.ReturnStmt:
			return depth > 0 || e.inFuncLit(p, scope)
		default:
			return false
		}
	}
}

func (e *aliasEscape) inFuncLit(n ast.Node, scope *ast.BlockStmt) bool {
	for p := e.parents[n]; p != nil && p != scope; p = e.parents[p] {
		if _, ok := p.(*ast.FuncLit); ok {
			return true
		}
	}
	return false
}

func (e *aliasEscape) callEscapes(call *ast.CallExpr, arg ast.Expr, depth int) bool {
	switch stmt := e.parents[call].(type) {
	case *ast.GoStmt:
		return true
	case *ast.DeferStmt:
		return stmt.Call == call
	}
	if id, ok := ast.Unparen(call.Fun).(*ast.Ident); ok {
		if _, builtin := e.ctx.Info.ObjectOf(id).(*types.Builtin); builtin {
			return id.Name == "append" || id.Name == "copy" && len(call.Args) == 2 && call.Args[1] == arg
		}
	}
	if _, isLit := ast.Unparen(arg).(*ast.FuncLit); isLit && runsLater(typeutil.Callee(e.ctx.Info, call)) {
		return true
	}
	fn := typeutil.StaticCallee(e.ctx.Info, call)
	if fn == nil || depth >= maxAliasCallDepth {
		return false
	}
	fn = fn.Origin()
	decl := funcDeclOf(fn, e.ctx)
	if decl == nil || decl.Body == nil {
		return false
	}
	v := e.calleeVar(call, arg, fn.Type().(*types.Signature))
	if v == nil {
		return false
	}
	e.add(decl)
	return e.varEscapes(v, decl.Body, depth+1)
}

// runsLater reports whether the callee starts the function it is given on another goroutine or after a delay, as errgroup.Group.Go and time.AfterFunc do.
func runsLater(callee types.Object) bool {
	fn, ok := callee.(*types.Func)
	return ok && (fn.Name() == "Go" || fn.Name() == "AfterFunc")
}

// calleeVar returns the receiver or parameter of the callee that arg is passed to.
func (e *aliasEscape) calleeVar(call *ast.CallExpr, arg ast.Expr, sig *types.Signature) *types.Var {
	i := slices.Index(call.Args, arg)
	if sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr); ok {
		if sel.X == arg {
			return sig.Recv()
		}
		if s := e.ctx.Info.Selections[sel]; s != nil && s.Kind() == types.MethodExpr {
			if i == 0 {
				return sig.Recv()
			}
			i--
		}
	}
	i = min(i, sig.Params().Len()-1)
	if i < 0 {
		return nil
	}
	return sig.Params().At(i)
}

// pointerMethod reports whether sel names a method with a pointer receiver, which keeps the pointer it is called on.
func (e *aliasEscape) pointerMethod(sel *ast.SelectorExpr) bool {
	s := e.ctx.Info.Selections[sel]
	if s == nil || s.Kind() != types.MethodVal {
		return false
	}
	_, ok := s.Obj().Type().(*types.Signature).Recv().Type().(*types.Pointer)
	return ok
}

func rangeValue(r *ast.RangeStmt) *ast.Ident {
	id, _ := r.Value.(*ast.Ident)
	return id
}

func (e *aliasEscape) assignEscapes(assign *ast.AssignStmt, value ast.Expr, scope *ast.BlockStmt, depth int) bool {
	i := slices.Index(assign.Rhs, value)
	if i < 0 || len(assign.Lhs) != len(assign.Rhs) {
		return false
	}
	id, ok := ast.Unparen(assign.Lhs[i]).(*ast.Ident)
	if !ok {
		return true
	}
	v, ok := e.ctx.Info.ObjectOf(id).(*types.Var)
	if !ok {
		return false
	}
	if v.Pos() >= scope.Pos() && v.Pos() < scope.End() {
		return e.varEscapes(v, scope, depth)
	}
	return depth > 0 || !e.leavesLoopNext(assign, scope)
}

func (e *aliasEscape) varEscapes(v *types.Var, scope *ast.BlockStmt, depth int) bool {
	if v.Name() == "_" || v.Name() == "" || e.visiting[v] {
		return false
	}
	e.visiting[v] = true
	defer delete(e.visiting, v)
	found := false
	ast.Inspect(scope, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && !found && id.Name == v.Name() && e.ctx.Info.Uses[id] == v {
			found = e.escapes(id, scope, depth)
		}
		return !found
	})
	return found
}

// leavesLoopNext reports whether the statement right after stmt leaves the loop, so the pointer kept in an outer variable stays valid.
func (e *aliasEscape) leavesLoopNext(stmt ast.Stmt, loopBody *ast.BlockStmt) bool {
	var list []ast.Stmt
	switch p := e.parents[stmt].(type) {
	case *ast.BlockStmt:
		list = p.List
	case *ast.CaseClause:
		list = p.Body
	case *ast.CommClause:
		list = p.Body
	default:
		return false
	}
	i := slices.Index(list, stmt)
	if i < 0 || i+1 == len(list) {
		return false
	}
	switch next := list[i+1].(type) {
	case *ast.ReturnStmt:
		return !e.inFuncLit(stmt, loopBody)
	case *ast.BranchStmt:
		return next.Tok == token.BREAK && !e.breaksInner(next, loopBody)
	}
	return false
}

// breaksInner reports whether brk ends a statement inside loopBody rather than the loop itself or an outer one.
func (e *aliasEscape) breaksInner(brk *ast.BranchStmt, loopBody *ast.BlockStmt) bool {
	for p := e.parents[brk]; p != nil && p != loopBody; p = e.parents[p] {
		switch p := p.(type) {
		case *ast.LabeledStmt:
			if brk.Label != nil && p.Label.Name == brk.Label.Name {
				return true
			}
		case *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt, *ast.ForStmt, *ast.RangeStmt:
			if brk.Label == nil {
				return true
			}
		}
	}
	return false
}

// NewImplicitAliasing detects a range variable's address that outlives its iteration (pre-Go 1.22).
func NewImplicitAliasing(id string, _ gosec.Config) (gosec.Rule, []ast.Node) {
	return &implicitAliasing{
		aliases:  make(map[*types.Var]*ast.BlockStmt),
		MetaData: issue.NewMetaData(id, "Implicit memory aliasing in for loop.", issue.Medium, issue.Medium),
	}, []ast.Node{(*ast.RangeStmt)(nil), (*ast.UnaryExpr)(nil)}
}
