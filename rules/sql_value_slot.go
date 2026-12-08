package rules

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"

	"github.com/securego/gosec/v2"
)

// Intentional: G201/G202 report only text in a value slot, so input as a table, column, ORDER BY or whole clause is NOT reported; keep these false positives removed.

const sqlMarker = "\x00"

var sqlValueKeywords = map[string]bool{
	"like": true, "ilike": true, "limit": true, "offset": true, "is": true, "regexp": true, "rlike": true,
	"glob": true, "values": true, "then": true, "else": true, "top": true, "escape": true, "in": true,
	"between": true, "interval": true,
}

var sqlClauseKeywords = map[string]bool{
	"select": true, "from": true, "where": true, "set": true, "order": true, "group": true, "having": true,
	"union": true, "returning": true, "join": true, "on": true,
}

type sqlQueryWalker struct {
	ctx      *gosec.Context
	text     strings.Builder
	visiting map[types.Object]bool
}

func newSQLQueryWalker(ctx *gosec.Context) *sqlQueryWalker {
	return &sqlQueryWalker{ctx: ctx, visiting: map[types.Object]bool{}}
}

func injectsSQLValue(expr ast.Expr, ctx *gosec.Context) bool {
	return newSQLQueryWalker(ctx).injects(expr)
}

// appendedTo returns the operands that query = query + a + b adds, or nil when the query does not come first.
func appendedTo(query types.Object, expr ast.Expr, ctx *gosec.Context) []ast.Expr {
	var parts []ast.Expr
	for {
		be, ok := ast.Unparen(expr).(*ast.BinaryExpr)
		if !ok || be.Op != token.ADD {
			return nil
		}
		parts = append([]ast.Expr{be.Y}, parts...)
		if id, ok := ast.Unparen(be.X).(*ast.Ident); ok && ctx.Info.ObjectOf(id) == query {
			return parts
		}
		expr = be.X
	}
}

func (w *sqlQueryWalker) injects(expr ast.Expr) bool {
	expr = ast.Unparen(expr)
	if text, ok := w.constantText(expr); ok {
		w.text.WriteString(text)
		return false
	}
	if be, ok := expr.(*ast.BinaryExpr); ok && be.Op == token.ADD {
		return w.injects(be.X) || w.injects(be.Y)
	}
	if call, ok := expr.(*ast.CallExpr); ok {
		switch w.fmtFunc(call) {
		case "Sprintf":
			return w.formatInjects(call)
		case "Sprint":
			return w.printInjects(call, "", "")
		case "Sprintln":
			return w.printInjects(call, " ", "\n")
		}
	}
	if w.isSafeText(expr, 0) {
		w.text.WriteString(sqlMarker)
		return false
	}
	return w.dynamic()
}

func (w *sqlQueryWalker) dynamic() bool {
	if isSQLValueSlot(w.text.String()) {
		return true
	}
	w.text.WriteString(sqlMarker)
	return false
}

func (w *sqlQueryWalker) constantText(expr ast.Expr) (string, bool) {
	value := w.ctx.Info.Types[expr].Value
	if value == nil || value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(value), true
}

func (w *sqlQueryWalker) fmtFunc(call *ast.CallExpr) string {
	fn := calledFunc(call, w.ctx)
	if fn == nil || fn.Pkg() == nil || fn.Pkg().Path() != "fmt" {
		return ""
	}
	return fn.Name()
}

func (w *sqlQueryWalker) isSprintf(call *ast.CallExpr) bool {
	return w.fmtFunc(call) == "Sprintf"
}

func (w *sqlQueryWalker) printInjects(call *ast.CallExpr, sep, end string) bool {
	if call.Ellipsis.IsValid() {
		return w.dynamic()
	}
	for i, arg := range call.Args {
		if i > 0 {
			w.text.WriteString(sep)
		}
		if text, ok := w.constantText(arg); ok {
			w.text.WriteString(text)
		} else if w.argInjects('v', arg) {
			return true
		}
	}
	w.text.WriteString(end)
	return false
}

func (w *sqlQueryWalker) formatInjects(call *ast.CallExpr) bool {
	if len(call.Args) == 0 {
		return w.dynamic()
	}
	format, ok := w.constantText(call.Args[0])
	if !ok {
		// Input as the format string writes SQL text of its own.
		return !w.isSafeText(call.Args[0], 0) || w.dynamic()
	}
	if call.Ellipsis.IsValid() {
		// The arguments are unknown, so any verb may print input.
		if strings.Contains(strings.ReplaceAll(format, "%%", ""), "%") {
			return true
		}
		w.text.WriteString(strings.ReplaceAll(format, "%%", "%"))
		return false
	}
	args := call.Args[1:]
	used := make([]bool, len(args))
	next := 0
	for i := 0; i < len(format); i++ {
		if format[i] != '%' {
			w.text.WriteByte(format[i])
			continue
		}
		i++
		for i < len(format) && strings.IndexByte("+-# 0123456789.", format[i]) >= 0 {
			i++
		}
		if i < len(format) && format[i] == '[' {
			end := strings.IndexByte(format[i:], ']')
			if end < 0 {
				return true
			}
			index, ok := parsePositive(format[i+1 : i+end])
			if !ok {
				return true
			}
			next = index - 1
			i += end + 1
		}
		if i >= len(format) || format[i] == '*' || format[i] == '[' {
			return true
		}
		if format[i] == '%' {
			w.text.WriteByte('%')
			continue
		}
		if next >= len(args) {
			return true
		}
		used[next] = true
		if w.argInjects(format[i], args[next]) {
			return true
		}
		next++
	}
	for _, u := range used {
		if !u {
			return true
		}
	}
	return false
}

func (w *sqlQueryWalker) argInjects(verb byte, arg ast.Expr) bool {
	if printsOwnText(verb, arg, w.ctx) {
		return w.dynamic()
	}
	if verb != 'c' && verb != 'q' && isPlainNumberOrBool(arg, w.ctx) {
		w.text.WriteString(sqlMarker)
		return false
	}
	if verb != 'q' && w.isSafeText(arg, 0) {
		w.text.WriteString(sqlMarker)
		return false
	}
	return w.dynamic()
}

// printsOwnText reports whether fmt prints arg through Format (any verb) or String, Error or GoString (%v, %s).
func printsOwnText(verb byte, arg ast.Expr, ctx *gosec.Context) bool {
	t := ctx.Info.TypeOf(arg)
	if t == nil {
		return false
	}
	ms := types.NewMethodSet(t)
	if ms.Lookup(nil, "Format") != nil {
		return true
	}
	return (verb == 'v' || verb == 's') &&
		(ms.Lookup(nil, "String") != nil || ms.Lookup(nil, "Error") != nil || ms.Lookup(nil, "GoString") != nil)
}

func isPlainNumberOrBool(arg ast.Expr, ctx *gosec.Context) bool {
	tv, ok := ctx.Info.Types[arg]
	if !ok || tv.Type == nil {
		return false
	}
	basic, ok := tv.Type.Underlying().(*types.Basic)
	return ok && basic.Info()&(types.IsNumeric|types.IsBoolean) != 0 &&
		types.NewMethodSet(tv.Type).Lookup(nil, "Format") == nil
}

func parsePositive(s string) (int, bool) {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n > 0
}

func (w *sqlQueryWalker) isSafeText(expr ast.Expr, depth int) bool {
	if depth > 4 {
		return false
	}
	expr = ast.Unparen(expr)
	if isSafeText(expr, w.ctx) {
		return true
	}
	switch e := expr.(type) {
	case *ast.BinaryExpr:
		return e.Op == token.ADD && w.isSafeText(e.X, depth+1) && w.isSafeText(e.Y, depth+1)
	case *ast.SliceExpr:
		return w.isSafeText(e.X, depth+1)
	case *ast.Ident:
		return w.isSafeVar(e, depth, false)
	case *ast.CallExpr:
		return gosec.TryResolve(e, w.ctx) || w.isSafeCall(e, depth)
	}
	return false
}

func (w *sqlQueryWalker) isSafeCall(call *ast.CallExpr, depth int) bool {
	fn := calledFunc(call, w.ctx)
	if fn == nil || fn.Pkg() == nil || call.Ellipsis.IsValid() {
		return false
	}
	if fn.Pkg().Path() == "strings" {
		switch fn.Name() {
		case "Join":
			return len(call.Args) == 2 && w.isSafeSlice(call.Args[0], depth+1) && w.isSafeText(call.Args[1], depth+1)
		case "Repeat":
			return len(call.Args) == 2 && w.isSafeText(call.Args[0], depth+1)
		case "Trim", "TrimLeft", "TrimRight", "TrimPrefix", "TrimSuffix", "TrimSpace", "ToLower", "ToUpper":
			for _, arg := range call.Args {
				if !w.isSafeText(arg, depth+1) {
					return false
				}
			}
			return len(call.Args) > 0
		}
		return false
	}
	if fn.Pkg() == w.ctx.Pkg {
		return w.returnsSafeText(fn, depth)
	}
	// Other packages have no source here, so a placeholder helper is trusted when only numbers go in.
	if !strings.Contains(strings.ToLower(fn.Name()), "placeholder") {
		return false
	}
	for _, arg := range call.Args {
		if !isPlainNumberOrBool(arg, w.ctx) {
			return false
		}
	}
	return true
}

func (w *sqlQueryWalker) returnsSafeText(fn *types.Func, depth int) bool {
	if w.visiting[fn] {
		return true
	}
	decl := funcDeclOf(fn, w.ctx)
	if decl == nil || decl.Body == nil || decl.Type.Results == nil || len(decl.Type.Results.List) != 1 ||
		len(decl.Type.Results.List[0].Names) > 1 {
		return false
	}
	named := len(decl.Type.Results.List[0].Names) == 1
	w.visiting[fn] = true
	defer delete(w.visiting, fn)
	safe, found := true, false
	ast.Inspect(decl.Body, func(n ast.Node) bool {
		switch r := n.(type) {
		case *ast.DeferStmt:
			// A deferred call can overwrite a named result after return.
			safe = !named
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			found = true
			if len(r.Results) != 1 || !w.isSafeText(r.Results[0], depth+1) {
				safe = false
			}
		}
		return safe
	})
	return safe && found
}

// funcDeclOf returns the declaration of fn when it is declared in the package being checked.
func funcDeclOf(fn *types.Func, ctx *gosec.Context) *ast.FuncDecl {
	file := gosec.ContainingFile(fn, ctx)
	if file == nil {
		return nil
	}
	for _, d := range file.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Name.Pos() == fn.Pos() {
			return fd
		}
	}
	return nil
}

func (w *sqlQueryWalker) isSafeSlice(expr ast.Expr, depth int) bool {
	if depth > 4 {
		return false
	}
	expr = ast.Unparen(expr)
	switch e := expr.(type) {
	case *ast.CompositeLit:
		for _, elt := range e.Elts {
			if !w.isSafeText(elt, depth+1) {
				return false
			}
		}
		return true
	case *ast.SliceExpr:
		return w.isSafeSlice(e.X, depth+1)
	case *ast.Ident:
		if e.Name == "nil" {
			return true
		}
		return w.isSafeVar(e, depth, true)
	case *ast.CallExpr:
		return w.isSafeSliceValue(e, depth)
	}
	return false
}

func (w *sqlQueryWalker) isSafeSliceValue(expr ast.Expr, depth int) bool {
	call, ok := ast.Unparen(expr).(*ast.CallExpr)
	if !ok {
		return w.isSafeSlice(expr, depth+1)
	}
	builtin, ok := w.ctx.Info.Uses[calledIdent(call)].(*types.Builtin)
	if !ok {
		return false
	}
	switch builtin.Name() {
	case "make":
		return true
	case "append":
		if len(call.Args) == 0 || !w.isSafeSlice(call.Args[0], depth+1) {
			return false
		}
		rest := call.Args[1:]
		if call.Ellipsis.IsValid() {
			return len(rest) == 1 && w.isSafeSlice(rest[0], depth+1)
		}
		for _, arg := range rest {
			if !w.isSafeText(arg, depth+1) {
				return false
			}
		}
		return true
	}
	return false
}

type sqlSafeVarKey struct {
	v     *types.Var
	slice bool
}

func (w *sqlQueryWalker) isSafeVar(id *ast.Ident, depth int, slice bool) bool {
	v, ok := w.ctx.Info.ObjectOf(id).(*types.Var)
	if !ok || v.IsField() {
		return false
	}
	if w.visiting[v] {
		return true
	}
	cache, _ := w.ctx.PassedValues["sql-safe-vars"].(map[sqlSafeVarKey]bool)
	if cache == nil && w.ctx.PassedValues != nil {
		cache = map[sqlSafeVarKey]bool{}
		w.ctx.PassedValues["sql-safe-vars"] = cache
	}
	key := sqlSafeVarKey{v, slice}
	if safe, ok := cache[key]; ok {
		return safe
	}
	// A result that leaned on a variable or function still being checked is not final.
	final := len(w.visiting) == 0
	safe := w.checkVar(v, depth, slice)
	if final && cache != nil {
		cache[key] = safe
	}
	return safe
}

func (w *sqlQueryWalker) checkVar(v *types.Var, depth int, slice bool) bool {
	isSafe := w.isSafeText
	if slice {
		isSafe = w.isSafeSliceValue
	}
	files, scope := []*ast.File{gosec.ContainingFile(v, w.ctx)}, v.Parent()
	if w.ctx.Pkg != nil && v.Parent() == w.ctx.Pkg.Scope() {
		if v.Exported() {
			return false
		}
		files, scope = w.ctx.PkgFiles, nil
	}
	if files[0] == nil {
		return false
	}
	w.visiting[v] = true
	defer delete(w.visiting, v)
	// A slice or array stays safe only while every use just reads it: copy, an alias or a call could fill it.
	isSlice := false
	switch v.Type().Underlying().(type) {
	case *types.Slice, *types.Array:
		isSlice = true
	}
	reads := map[*ast.Ident]bool{}
	markRead := func(e ast.Expr) {
		for {
			e = ast.Unparen(e)
			if se, ok := e.(*ast.SliceExpr); ok {
				e = se.X
				continue
			}
			if id, ok := e.(*ast.Ident); ok {
				reads[id] = true
			}
			return
		}
	}
	safe, defined := true, false
	check := func(rhs ast.Expr, element bool) {
		if element {
			safe = w.isSafeText(rhs, depth+1)
		} else {
			safe = isSafe(rhs, depth+1)
		}
	}
	inspect := func(n ast.Node) bool {
		if !safe || n == nil {
			return false
		}
		if scope != nil && (n.End() < scope.Pos() || n.Pos() > scope.End()) {
			return false
		}
		switch s := n.(type) {
		case *ast.Ident:
			if isSlice && w.ctx.Info.Uses[s] == v && !reads[s] {
				safe = false
			}
		case *ast.IndexExpr:
			markRead(s.X)
		case *ast.CallExpr:
			if w.readsSlice(s) {
				markRead(s.Args[0])
			}
		case *ast.ValueSpec:
			for i, name := range s.Names {
				if w.ctx.Info.Defs[name] != v {
					continue
				}
				defined = true
				if len(s.Values) == len(s.Names) {
					check(s.Values[i], false)
				} else if len(s.Values) != 0 {
					safe = false
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range s.Lhs {
				target, index := w.assignedVar(lhs)
				if target != v {
					continue
				}
				defined = defined || s.Tok == token.DEFINE
				if len(s.Rhs) != len(s.Lhs) {
					safe = false
					return false
				}
				markRead(lhs)
				if call, ok := ast.Unparen(s.Rhs[i]).(*ast.CallExpr); ok && !index && w.isBuiltin(call, "append") && len(call.Args) > 0 {
					markRead(call.Args[0])
				}
				if _, ok := ast.Unparen(s.Rhs[i]).(*ast.SliceExpr); ok && !index {
					markRead(s.Rhs[i])
				}
				check(s.Rhs[i], index)
			}
		case *ast.RangeStmt:
			for _, e := range []ast.Expr{s.Key, s.Value} {
				if target, _ := w.assignedVar(e); target == v {
					safe = false
				}
			}
			markRead(s.X)
		case *ast.UnaryExpr:
			x := ast.Unparen(s.X)
			if ie, ok := x.(*ast.IndexExpr); ok {
				x = ast.Unparen(ie.X)
			}
			if id, ok := x.(*ast.Ident); ok && s.Op == token.AND && w.ctx.Info.Uses[id] == v {
				safe = false
			}
		}
		return safe
	}
	for _, f := range files {
		ast.Inspect(f, inspect)
	}
	return safe && defined
}

// readsSlice reports whether call only reads the slice passed as its first argument.
func (w *sqlQueryWalker) readsSlice(call *ast.CallExpr) bool {
	if len(call.Args) == 0 {
		return false
	}
	if w.isBuiltin(call, "len") || w.isBuiltin(call, "cap") {
		return true
	}
	fn := calledFunc(call, w.ctx)
	return fn != nil && fn.Pkg() != nil && fn.Pkg().Path() == "strings" && fn.Name() == "Join"
}

func (w *sqlQueryWalker) isBuiltin(call *ast.CallExpr, name string) bool {
	b, ok := w.ctx.Info.Uses[calledIdent(call)].(*types.Builtin)
	return ok && b.Name() == name
}

func (w *sqlQueryWalker) assignedVar(expr ast.Expr) (types.Object, bool) {
	switch e := ast.Unparen(expr).(type) {
	case *ast.Ident:
		return w.ctx.Info.ObjectOf(e), false
	case *ast.IndexExpr:
		x := ast.Unparen(e.X)
		for se, ok := x.(*ast.SliceExpr); ok; se, ok = x.(*ast.SliceExpr) {
			x = ast.Unparen(se.X)
		}
		if id, ok := x.(*ast.Ident); ok {
			return w.ctx.Info.ObjectOf(id), true
		}
	}
	return nil, false
}

func calledIdent(call *ast.CallExpr) *ast.Ident {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.Ident:
		return fun
	case *ast.SelectorExpr:
		return fun.Sel
	}
	return nil
}

func calledFunc(call *ast.CallExpr, ctx *gosec.Context) *types.Func {
	id := calledIdent(call)
	if id == nil || ctx.Info == nil {
		return nil
	}
	fn, _ := ctx.Info.ObjectOf(id).(*types.Func)
	return fn
}

func isSQLValueSlot(sql string) bool {
	quote, start, _ := scanSQL(sql)
	switch quote {
	case '\'':
		return true
	case '`':
		return false
	case '"':
		return isSQLValueSlot(sql[:start])
	}
	if strings.HasSuffix(sql, sqlMarker) {
		return isSQLValueSlot(strings.TrimRight(sql, sqlMarker+"_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"))
	}
	s := strings.ToLower(strings.TrimRight(sql, " \t\r\n"))
	if s == "" {
		return true
	}
	switch last := s[len(s)-1]; {
	case strings.IndexByte("=<>!~+-*/|&^%", last) >= 0:
		return true
	case last == '(':
		return opensSQLValueList(s[:len(s)-1])
	case last == ',':
		_, _, outside := scanSQL(s)
		return inSQLValueList(outside)
	case last == '.':
		return false
	}
	word := lastSQLWord(s)
	switch word {
	case "and":
		return endsBetweenBound(s)
	case "not":
		return lastSQLWord(s[:len(s)-len(word)]) == "is"
	case "first", "next":
		return lastSQLWord(s[:len(s)-len(word)]) == "fetch"
	case "when":
		return !inSearchedCase(s[:len(s)-len(word)])
	}
	return sqlValueKeywords[word]
}

// inSearchedCase reports whether s ends inside CASE WHEN …, whose every WHEN takes a condition, not a value.
func inSearchedCase(s string) bool {
	_, _, s = scanSQL(s)
	words := strings.FieldsFunc(s, func(r rune) bool { return r > 127 || !isSQLWordByte(byte(r)) })
	depth := 0
	for i := len(words) - 1; i >= 0; i-- {
		switch words[i] {
		case "end":
			depth++
		case "case":
			if depth == 0 {
				return i+1 == len(words) || words[i+1] == "when"
			}
			depth--
		}
	}
	return false
}

// endsBetweenBound reports whether s ends with the AND of BETWEEN low AND.
func endsBetweenBound(s string) bool {
	words := strings.Fields(s)
	for i := len(words) - 2; i >= 0; i-- {
		switch words[i] {
		case "and":
			return false
		case "between":
			return true
		}
	}
	return false
}

func opensSQLValueList(before string) bool {
	word := lastSQLWord(before)
	switch word {
	case "in", "values", "any", "all":
		return true
	case "":
		return isSQLValueSlot(before)
	}
	// A function call such as LOWER( takes values when the call itself is a value.
	trimmed := strings.TrimRight(before, " \t\r\n")
	return isSQLValueSlot(before) || isSQLValueSlot(trimmed[:len(trimmed)-len(word)])
}

func inSQLValueList(s string) bool {
	depth := 0
	for i := len(s) - 1; i >= 0; i-- {
		switch s[i] {
		case ')':
			depth++
		case '(':
			if depth == 0 {
				return !hasSQLClauseWord(s[i+1:]) && opensSQLValueList(s[:i])
			}
			depth--
		}
	}
	// MySQL's LIMIT offset, count is the one value list without parentheses.
	item := strings.TrimRight(s[:len(s)-1], " \t\r\n")
	return lastSQLWord(item[:strings.LastIndexAny(item, " \t\r\n")+1]) == "limit" || endsValuesRow(s)
}

// endsValuesRow reports whether s, with quoted text already emptied, ends with "VALUES (…)," or a later row.
func endsValuesRow(s string) bool {
	s = strings.TrimRight(s, " \t\r\n")
	if !strings.HasSuffix(s, ",") {
		return false
	}
	s = strings.TrimRight(s[:len(s)-1], " \t\r\n")
	if !strings.HasSuffix(s, ")") {
		return false
	}
	depth := 0
	for i := len(s) - 1; i >= 0; i-- {
		switch s[i] {
		case ')':
			depth++
		case '(':
			if depth--; depth == 0 {
				return lastSQLWord(s[:i]) == "values" || endsValuesRow(s[:i])
			}
		}
	}
	return false
}

// hasSQLClauseWord reports whether s starts a new clause outside its nested parentheses, ending any value list before it.
func hasSQLClauseWord(s string) bool {
	depth, start := 0, -1
	for i := 0; i <= len(s); i++ {
		if i < len(s) && isSQLWordByte(s[i]) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 && depth == 0 && sqlClauseKeywords[strings.ToLower(s[start:i])] {
			return true
		}
		start = -1
		if i < len(s) && s[i] == '(' {
			depth++
		} else if i < len(s) && s[i] == ')' {
			depth--
		}
	}
	return false
}

func isSQLWordByte(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func lastSQLWord(s string) string {
	s = strings.TrimRight(s, " \t\r\n")
	end := len(s)
	start := end
	for start > 0 && isSQLWordByte(s[start-1]) {
		start--
	}
	return strings.ToLower(s[start:end])
}

// scanSQL returns the open quote at the end of sql, where it starts, and sql without comments or quoted text; an open comment or $tag$ counts as '.
func scanSQL(sql string) (quote byte, start int, outside string) {
	var b strings.Builder
	start = -1
	for i := 0; i < len(sql); i++ {
		c := sql[i]
		switch {
		case quote == 0 && c == '-' && strings.HasPrefix(sql[i:], "--"):
			end := strings.IndexByte(sql[i:], '\n')
			if end < 0 {
				return '\'', i, b.String()
			}
			b.WriteByte(' ')
			i += end
		case quote == 0 && c == '/' && strings.HasPrefix(sql[i:], "/*"):
			end := strings.Index(sql[i+2:], "*/")
			if end < 0 {
				return '\'', i, b.String()
			}
			b.WriteByte(' ')
			i += end + 3
		case quote == 0 && c == '$' && (i == 0 || !isSQLWordByte(sql[i-1])):
			tag := dollarQuoteTag(sql[i:])
			if tag == "" {
				b.WriteByte(c)
				continue
			}
			end := strings.Index(sql[i+len(tag):], tag)
			if end < 0 {
				return '\'', i, b.String()
			}
			b.WriteString("''")
			i += len(tag) + end + len(tag) - 1
		case quote == 0:
			if c == '\'' || c == '"' || c == '`' {
				quote, start = c, i
			}
			b.WriteByte(c)
		case quote != '`' && c == '\\':
			i++
		case c == quote:
			quote = 0
			b.WriteByte(c)
		}
	}
	return quote, start, b.String()
}

// dollarQuoteTag returns the $tag$ or $$ that s starts with, or "".
func dollarQuoteTag(s string) string {
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case c == '$':
			return s[:i+1]
		case c >= '0' && c <= '9' && i == 1, !isSQLWordByte(c):
			return ""
		}
	}
	return ""
}
