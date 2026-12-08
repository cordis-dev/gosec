package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG202 - SQL query string building via string concatenation
var SampleCodeG202 = []CodeSample{
	{[]string{`
// infixed concatenation
package main

import (
	"database/sql"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}

  q := "INSERT INTO foo (name) VALUES ('" + os.Args[0] + "')"
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"database/sql"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query("SELECT * FROM foo WHERE name = " + os.Args[1])
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// case insensitive match
package main

import (
	"database/sql"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query("select * from foo where name = " + os.Args[1])
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// context match
package main

import (
    "context"
	"database/sql"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.QueryContext(context.Background(), "select * from foo where name = " + os.Args[1])
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// DB transaction check
package main

import (
    "context"
	"database/sql"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	tx, err := db.Begin()
	if err != nil {
		panic(err)
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(context.Background(), "select * from foo where name = " + os.Args[1])
	if err != nil {
		panic(err)
	}
	defer rows.Close()
	if err := tx.Commit(); err != nil {
		panic(err)
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// DB connection check
package main

import (
    "context"
	"database/sql"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	conn, err := db.Conn(context.Background())
	if err != nil {
		panic(err)
	}
	rows, err := conn.QueryContext(context.Background(), "select * from foo where name = " + os.Args[1])
	if err != nil {
		panic(err)
	}
	defer rows.Close()
	if err := conn.Close(); err != nil {
		panic(err)
	}
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// multiple string concatenation
package main

import (
	"database/sql"
	"os"
)

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query("SELECT * FROM foo" + "WHERE name = " + os.Args[1])
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// false positive
package main

import (
	"database/sql"
)

var staticQuery = "SELECT * FROM foo WHERE age < "
func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query(staticQuery + "32")
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"database/sql"
)

const age = "32"

var staticQuery = "SELECT * FROM foo WHERE age < "

func main(){
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
			panic(err)
	}
	rows, err := db.Query(staticQuery + age)
	if err != nil {
			panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

const gender = "M"
`, `
package main

import (
		"database/sql"
)

const age = "32"

var staticQuery = "SELECT * FROM foo WHERE age < "

func main(){
		db, err := sql.Open("sqlite3", ":memory:")
		if err != nil {
				panic(err)
		}
		rows, err := db.Query("SELECT * FROM foo WHERE gender = " + gender)
		if err != nil {
				panic(err)
		}
		defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// ExecContext match
package main

import (
	"context"
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	result, err := db.ExecContext(context.Background(), "select * from foo where name = "+os.Args[1])
	if err != nil {
		panic(err)
	}
	fmt.Println(result)
}`}, 1, gosec.NewConfig()},
	{[]string{`
// Exec match
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	result, err := db.Exec("select * from foo where name = " + os.Args[1])
	if err != nil {
		panic(err)
	}
	fmt.Println(result)
}`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"database/sql"
	"fmt"
)
const gender = "M"
const age = "32"

var staticQuery = "SELECT * FROM foo WHERE age < "

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	result, err := db.Exec("SELECT * FROM foo WHERE gender = " + gender)
	if err != nil {
		panic(err)
	}
	fmt.Println(result)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"database/sql"
	"fmt"
	_ "github.com/lib/pq"
)

func main() {
	db, err := sql.Open("postgres", "user=postgres password=password dbname=mydb sslmode=disable")
	if err!= nil {
		panic(err)
	}
	defer db.Close()

	var username string
	fmt.Println("请输入用户名:")
	fmt.Scanln(&username)

	var query string = "SELECT * FROM users WHERE username = '" + username + "'"
	rows, err := db.Query(query)
	if err!= nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM album WHERE id = "
	query += os.Args[0]
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"fmt"
	"os"
)

func main() {
	query := "SELECT * FROM album WHERE id = "
	query += os.Args[0]
	fmt.Println(query)
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM album WHERE id = "
	query = query + os.Args[0] // risky reassignment concatenation
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"database/sql"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM album WHERE id = "
	query = query + "42" // safe literal reassignment concatenation
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Shadowing edge case: tainted mutation on shadowed variable - should NOT flag
// The outer 'query' is safe and passed to db.Query.
// The inner shadowed 'query' is mutated with tainted input (irrelevant).
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE id = 42" // safe outer query
	{
		query := "base"                    // shadows outer query
		query += os.Args[1]                // tainted mutation on shadow - should be ignored
		_ = query                          // prevent unused warning
	}
	rows, err := db.Query(query) // uses safe outer query
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// Shadowing edge case: no mutation on shadow, safe outer - regression guard
package main

import (
	"database/sql"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE id = 42"
	{
		query := "shadowed but unused"
		_ = query
	}
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// package-level SQL string with tainted concatenation in init()
package main

import (
	"os"
)

var query string = "SELECT * FROM foo WHERE name = "

func init() {
	query += os.Args[1]
}
`, `
package main

import (
	"database/sql"
)

func main() {
	db, _ := sql.Open("sqlite3", ":memory:")
	_, _ = db.Query(query)
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// strings.Builder assembling a constant SQL fragment - should NOT flag
package main

import (
	"database/sql"
	"strings"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	ids := []int{1, 2, 3}
	var ph strings.Builder
	for i := range ids {
		if i > 0 {
			ph.WriteString(",")
		}
		ph.WriteString("?")
	}
	placeholders := ph.String()
	q := "SELECT col1 FROM table1 WHERE id IN (" + placeholders + ")"
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// strings.Builder fed with tainted input - should flag
package main

import (
	"database/sql"
	"os"
	"strings"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	var ph strings.Builder
	for _, a := range os.Args {
		ph.WriteString(a)
	}
	q := "SELECT col1 FROM table1 WHERE id IN (" + ph.String() + ")"
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// typed constant converted to string - should NOT flag
package main

import (
	"database/sql"
)

type tableName string

const usersTable tableName = "users"

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query("SELECT * FROM " + string(usersTable) + " WHERE id = 1")
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// typed variable converted to string - should flag
package main

import (
	"database/sql"
	"os"
)

type tableName string

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	table := tableName(os.Args[1])
	rows, err := db.Query("SELECT * FROM foo WHERE name = " + string(table))
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// numbered placeholder appended with an integer verb - safe
package main

import (
	"database/sql"
	"fmt"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	args := []any{}
	argCount := 1
	query := "SELECT * FROM foo WHERE 1=1"
	query += fmt.Sprintf(" AND id > $%d", argCount)
	args = append(args, 10)
	argCount++
	query += fmt.Sprintf(" LIMIT $%d", argCount)
	args = append(args, 5)
	rows, err := db.Query(query, args...)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// numbered placeholder concatenated with an integer verb - safe
package main

import (
	"database/sql"
	"fmt"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	args := []any{5}
	argCount := len(args)
	query := "SELECT * FROM foo" + fmt.Sprintf(" LIMIT $%d", argCount)
	rows, err := db.Query(query, args...)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// x = x + Sprintf with an integer verb - safe
package main

import (
	"database/sql"
	"fmt"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	args := []any{}
	argCount := 1
	query := "SELECT * FROM foo WHERE 1=1"
	query = query + fmt.Sprintf(" LIMIT $%d", argCount)
	args = append(args, 5)
	rows, err := db.Query(query, args...)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// string verb appended through Sprintf - should flag
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	args := []any{}
	argCount := 1
	query := "SELECT * FROM foo WHERE 1=1"
	query += fmt.Sprintf(" AND name = '%s'", os.Args[1])
	_ = argCount
	rows, err := db.Query(query, args...)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// integer verb next to a string verb - should flag
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	args := []any{}
	argCount := 1
	query := "SELECT * FROM foo WHERE 1=1"
	query += fmt.Sprintf(" AND id = $%d AND name = '%s'", argCount, os.Args[1])
	rows, err := db.Query(query, args...)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// %v verb appended through Sprintf - should flag
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	args := []any{}
	argCount := 1
	query := "SELECT * FROM foo WHERE 1=1"
	query += fmt.Sprintf(" LIMIT %v", os.Args[1])
	_ = argCount
	rows, err := db.Query(query, args...)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// integer verb fed a string prints the string - should flag
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	args := []any{}
	argCount := 1
	query := "SELECT * FROM foo WHERE 1=1"
	query += fmt.Sprintf(" LIMIT %d", os.Args[1])
	_ = argCount
	rows, err := db.Query(query, args...)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// extra string argument is printed after the format - should flag
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	args := []any{}
	argCount := 1
	query := "SELECT * FROM foo WHERE 1=1"
	query += fmt.Sprintf(" LIMIT $%d", argCount, os.Args[1])
	rows, err := db.Query(query, args...)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// non-constant format string - should flag
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	args := []any{}
	argCount := 1
	query := "SELECT * FROM foo WHERE 1=1"
	query += fmt.Sprintf(os.Args[1], argCount)
	rows, err := db.Query(query, args...)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// format held in a named constant with an integer verb - safe
package main

import (
	"database/sql"
	"fmt"
	"os"
)

const limitClause = " LIMIT %d"

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += fmt.Sprintf(limitClause, n)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// integer verb fed a reassigned string variable - should flag
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := "5"
	n = os.Args[1]
	query += fmt.Sprintf(" LIMIT %d", n)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// format variable reassigned from user input - should flag
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	f := " LIMIT %d"
	f = os.Args[1]
	query += fmt.Sprintf(f, 5)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// numeric type with its own Format method - should flag
package main

import (
	"database/sql"
	"fmt"
	"os"
)

type id int

func (id) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte(os.Args[1]))
}

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	query += fmt.Sprintf(" AND id = %d", id(len(os.Args)))
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// %c turns an integer into an arbitrary character - should flag
package main

import (
	"database/sql"
	"fmt"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n, _ := strconv.Atoi(os.Args[1])
	query += fmt.Sprintf(" AND name = %c", rune(n))
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// integer verbs with a variable and a constant argument - safe
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += fmt.Sprintf(" LIMIT %d OFFSET %d", n, 10)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// other fmt functions have no format to check - should flag
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	query += fmt.Sprint(" AND name = ", os.Args[1])
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// strconv.Itoa appended to a query - safe
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += " LIMIT " + strconv.Itoa(n)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// strconv.Itoa concatenated in the query argument - safe
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	n := len(os.Args)
	rows, err := db.Query("SELECT * FROM foo LIMIT " + strconv.Itoa(n))
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// strconv.FormatInt in the declaration of a query - safe
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	n := int64(len(os.Args))
	query := "SELECT * FROM foo LIMIT " + strconv.FormatInt(n, 10)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// strconv.FormatUint and FormatBool, parenthesized - safe
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += (" AND a = " + strconv.FormatUint(uint64(n), 16)) + " AND b = " + (strconv.FormatBool(n > 1))
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// dot-imported strconv.Itoa - safe
package main

import (
	"database/sql"
	"os"
	. "strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += Itoa(n)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// safe formatting call inside an appended concatenation - safe
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += " LIMIT " + fmt.Sprintf("%d", n)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// strconv.Quote does not make input safe for SQL - should flag
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += " AND name = " + strconv.Quote(os.Args[n-1])
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// local function named Itoa - should flag
package main

import (
	"database/sql"
	"os"
)

func Itoa(i int) string { return os.Args[i] }

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += " AND name = " + Itoa(n)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// method named Itoa - should flag
package main

import (
	"database/sql"
	"os"
)

type converter struct{}

func (converter) Itoa(i int) string { return os.Args[i] }

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	var strconv converter
	query += " AND name = " + strconv.Itoa(n)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// function variable first set to strconv.Itoa - should flag
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	convert := strconv.Itoa
	convert = func(i int) string { return os.Args[i] }
	query += " AND name = " + convert(n)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// tainted value after a safe conversion - should flag
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += " LIMIT " + strconv.Itoa(n) + os.Args[1]
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// tainted value before a safe conversion - should flag
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += " AND name = " + os.Args[1] + strconv.Itoa(n)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// strconv.FormatInt in a base that can spell words - should flag
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += " LIMIT " + strconv.FormatInt(int64(n), 36)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// strconv.FormatInt in a variable base - should flag
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += " LIMIT " + strconv.FormatInt(int64(n), n)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// strconv.FormatUint taking both arguments from a call - should flag
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func parts() (uint64, int) { return uint64(len(os.Args)), 36 }

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	query += " LIMIT " + strconv.FormatUint(parts())
	_ = n
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// reassigned variable in parentheses - should flag
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	name := " AND name = 1"
	name = os.Args[n-1]
	query += " AND name = " + (name)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// reassigned variable in parentheses beside a constant - should flag
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	name := " AND name = 1"
	name = os.Args[n-1]
	query += " AND name = " + (name + " ")
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// reassigned variable beside a safe conversion - should flag
package main

import (
	"database/sql"
	"os"
	"strconv"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	n := len(os.Args)
	name := " AND name = "
	name = os.Args[n-1]
	query += " AND name = " + name + strconv.Itoa(n)
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// result of calling a function literal - should flag
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	query += " AND name = " + func() string { return os.Args[1] }()
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// table name from input after FROM - not a value, intentionally NOT flagged
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query("SELECT id FROM " + os.Args[1] + " WHERE id = ?", 1)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// backtick-quoted table name - intentionally NOT flagged
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query("DELETE FROM ` + "`" + `" + os.Args[1] + "` + "`" + ` WHERE 1 = 1")
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// placeholder list joined into IN ( ) - should NOT flag
package main

import (
	"database/sql"
	"os"
	"strings"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	ph := make([]string, len(os.Args))
	for i := range ph {
		ph[i] = "?"
	}
	rows, err := db.Query("DELETE FROM foo WHERE id IN (" + strings.Join(ph, ",") + ")")
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// placeholder helper function - should NOT flag
package main

import (
	"database/sql"
	"os"
	"strings"
)

func marks(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := "SELECT id FROM foo WHERE id IN (" + marks(len(os.Args)) + ")"
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// WHERE clause joined from conditions - intentionally NOT flagged
package main

import (
	"database/sql"
	"os"
	"strings"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo"
	query += " WHERE " + strings.Join(os.Args[1:], " AND ")
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// input values quoted inside IN ( ) - should flag
package main

import (
	"database/sql"
	"os"
	"strings"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query("SELECT id FROM foo WHERE id IN ('" + strings.Join(os.Args[1:], "','") + "')")
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// helper returning its argument - should flag
package main

import (
	"database/sql"
	"os"
)

func wrap(s string) string {
	return s
}

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query("SELECT id FROM foo WHERE id IN (" + wrap(os.Args[1]) + ")")
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// BETWEEN bound from input - should flag
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	rows, err := db.Query("SELECT id FROM foo WHERE id BETWEEN 1 AND " + os.Args[1])
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// input as an SQL function argument, quoted BETWEEN bound and LIMIT count - should flag
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	db.Query("SELECT id FROM foo WHERE name = LOWER(" + os.Args[1] + ")")
	db.Query("SELECT id FROM foo WHERE name BETWEEN 'a b' AND " + os.Args[1])
	db.Query("SELECT id FROM foo LIMIT 10, " + os.Args[1])
	db.Query("SELECT id FROM foo WHERE flags & " + os.Args[1])
}
`}, 4, gosec.NewConfig()},
	{[]string{`
// placeholder slice filled by copy and through an alias - should flag
package main

import (
	"database/sql"
	"os"
	"strings"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	ph := make([]string, 2)
	copy(ph, os.Args)
	db.Query("SELECT id FROM foo WHERE id IN (" + strings.Join(ph, ",") + ")")
	ph2 := make([]string, 2)
	alias := ph2
	alias[0] = os.Args[1]
	db.Query("SELECT id FROM foo WHERE id IN (" + strings.Join(ph2, ",") + ")")
}
`}, 2, gosec.NewConfig()},
	{[]string{`
// input appended into an IN list opened by the declaration - should flag
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	q := "SELECT id FROM foo WHERE id IN (0"
	for _, id := range os.Args {
		q += ", " + id
	}
	q += ")"
	rows, err := db.Query(q)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// column list, function on a column, and condition after BETWEEN - should NOT flag
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	db.Query("INSERT INTO foo ("+os.Args[1]+") VALUES (?)", 1)
	db.Query("SELECT id FROM foo WHERE LOWER("+os.Args[1]+") = ?", 1)
	db.Query("SELECT id FROM foo WHERE a BETWEEN 1 AND 2 AND " + os.Args[1])
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// ORDER BY list appended to a declared query - intentionally NOT flagged
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT id, name FROM foo"
	query += " ORDER BY id, " + os.Args[1]
	rows, err := db.Query(query)
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// placeholder slice resliced before the join - should NOT flag
package main

import (
	"database/sql"
	"os"
	"strings"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	ph := make([]string, len(os.Args))
	for i := range ph {
		ph[i] = "?"
	}
	ph = ph[:len(ph)-1]
	rows, err := db.Query("SELECT id FROM foo WHERE id IN (" + strings.Join(ph, ",") + ")")
	if err != nil {
		panic(err)
	}
	defer rows.Close()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// CASE WHEN condition is a clause, simple CASE WHEN takes a value - should flag once
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	_, err = db.Query("SELECT CASE WHEN " + os.Args[1] + " THEN 1 END FROM foo")
	_, err = db.Query("SELECT CASE status WHEN " + os.Args[2] + " THEN 1 END FROM foo")
	_ = err
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// apostrophe in a closed SQL comment, input inside an open comment - should flag once
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	_, err = db.Query("SELECT id FROM foo -- don't\nORDER BY " + os.Args[1])
	_, err = db.Query("SELECT id FROM foo -- " + os.Args[2])
	_ = err
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// exported package variable can be set by another package, unexported one cannot - should flag once
package main

import (
	"database/sql"
)

var Status = "'active'"

var status = "'active'"

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	_, err = db.Query("SELECT id FROM foo WHERE status = " + Status)
	_, err = db.Query("SELECT id FROM foo WHERE status = " + status)
	_ = err
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// array filled through a slice of it, element written through a re-slice - should flag twice
package main

import (
	"database/sql"
	"os"
	"strings"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	var arr [2]string
	copy(arr[:], os.Args)
	_, err = db.Query("SELECT id FROM foo WHERE id IN (" + strings.Join(arr[:], ",") + ")")
	ph := make([]string, 2)
	ph[1:][0] = os.Args[1]
	_, err = db.Query("SELECT id FROM foo WHERE id IN (" + strings.Join(ph, ",") + ")")
	_ = err
}
`}, 2, gosec.NewConfig()},
	{[]string{`
// array set element by element to constants, function with a named result and no defer - should not flag
package main

import (
	"database/sql"
	"strings"
)

func mark() (s string) {
	return "?"
}

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	var arr [2]string
	arr[0], arr[1] = "?", "?"
	_, err = db.Query("SELECT id FROM foo WHERE id IN (" + strings.Join(arr[:], ",") + ")")
	_, err = db.Query("SELECT id FROM foo WHERE id = " + mark())
	_ = err
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// deferred closure overwrites a named result, Sprintf with spread arguments - should flag twice
package main

import (
	"database/sql"
	"fmt"
	"os"
)

func mk() (s string) {
	defer func() { s = os.Args[1] }()
	return "?"
}

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	args := []any{os.Args[1]}
	_, err = db.Query("SELECT id FROM foo WHERE id = " + mk())
	_, err = db.Query("SELECT * FROM foo WHERE " + fmt.Sprintf("name = '%s'", args...))
	_ = err
}
`}, 2, gosec.NewConfig()},
	{[]string{`
// bracket or keyword inside a literal of a value list, input in a Postgres dollar-quoted string - should flag four times
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	_, err = db.Query("INSERT INTO foo VALUES ('smile :)', " + os.Args[1] + ")")
	_, err = db.Query("INSERT INTO foo VALUES ('from', " + os.Args[2] + ")")
	_, err = db.Query("SELECT * FROM foo WHERE body = $$" + os.Args[3] + "$$")
	_, err = db.Query("SELECT * FROM foo WHERE body = $body$" + os.Args[4] + "$body$")
	_ = err
}
`}, 4, gosec.NewConfig()},
	{[]string{`
// closed dollar-quoted string and quoted brackets before ORDER BY, $1 placeholder - should not flag
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	_, err = db.Query("SELECT id FROM foo WHERE body = $$it's$$ ORDER BY " + os.Args[1])
	_, err = db.Query("SELECT id FROM foo WHERE name IN ('a,(b') ORDER BY " + os.Args[2])
	_, err = db.Query("SELECT id FROM foo WHERE id = $1 ORDER BY " + os.Args[3], 7)
	_ = err
}
`}, 0, gosec.NewConfig()},
	{[]string{`
// columns appended to an UPDATE SET list are intentionally NOT flagged; an IN list opened by an earlier append is - should flag once
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	update := "UPDATE foo SET a = ?"
	for _, col := range os.Args {
		update += ", " + col + " = ?"
	}
	update += " WHERE id = ?"
	_, err = db.Query(update, 1, 2)
	ids := "SELECT id FROM foo WHERE 1 = 1"
	ids += " AND id IN (0"
	for _, id := range os.Args {
		ids += ", " + id
	}
	ids += ")"
	_, err = db.Query(ids)
	_ = err
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// input in a later VALUES row or as a whole row - should flag 3; a column after a function call is not
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	_, err = db.Query("INSERT INTO foo VALUES (1, 'a'), (" + os.Args[1] + ", 'b')")
	_, err = db.Query("INSERT INTO foo VALUES (1, 'a'), (2, " + os.Args[2] + ")")
	_, err = db.Query("INSERT INTO foo VALUES (1, 'a'), " + os.Args[3])
	_, err = db.Query("SELECT COUNT(id), " + os.Args[4] + " FROM foo")
	_ = err
}
`}, 3, gosec.NewConfig()},
	{[]string{`
// query = query + value; ORDER BY appended the same way is intentionally NOT flagged - should flag once
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	byName := "SELECT * FROM foo WHERE 1 = 1"
	byName = byName + " AND name = '" + os.Args[1] + "'"
	_, err = db.Query(byName)
	sorted := "SELECT * FROM foo"
	sorted = sorted + " ORDER BY " + os.Args[2]
	_, err = db.Query(sorted)
	_ = err
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// every WHEN of CASE WHEN takes a condition, a later WHEN of simple CASE takes a value - should flag once
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	_, err = db.Query("SELECT CASE WHEN a = 1 THEN 'x' WHEN " + os.Args[1] + " THEN 'y' END FROM foo")
	_, err = db.Query("SELECT CASE a WHEN 1 THEN 'x' WHEN " + os.Args[2] + " THEN 'y' END FROM foo")
	_ = err
}
`}, 1, gosec.NewConfig()},
	{[]string{`
// a whole clause appended after a complete condition is intentionally NOT flagged
package main

import (
	"database/sql"
	"os"
)

func main() {
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		panic(err)
	}
	query := "SELECT * FROM foo WHERE 1=1"
	query += os.Args[1]
	_, err = db.Query(query)
	_ = err
}
`}, 0, gosec.NewConfig()},
}
