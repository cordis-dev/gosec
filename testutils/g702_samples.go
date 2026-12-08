package testutils

import "github.com/securego/gosec/v2"

// SampleCodeG702 - Command injection via taint analysis
var SampleCodeG702 = []CodeSample{
	{[]string{`
package main

import (
	"net/http"
	"os/exec"
)

func handler(r *http.Request) {
	filename := r.URL.Query().Get("file")
	cmd := exec.Command("cat", filename)
	cmd.Run()
}
`}, 1, gosec.NewConfig()},
	// Intentionally NOT flagged: commands from arguments, env vars or stdin are chosen by whoever runs the program
	{[]string{`
package main

import (
	"bufio"
	"os"
	"os/exec"
)

func dynamicCommand(in *bufio.Reader) {
	exec.Command("sh", "-c", os.Args[1]).Run()
	exec.Command(os.Getenv("EDITOR"), "notes.txt").Run()
	line, _ := in.ReadString('\n')
	exec.Command("sh", "-c", line).Run()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"os/exec"
)

func safeCommand() {
	// Safe - no user input
	exec.Command("ls", "-la").Run()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"net/http"
	"os/exec"
)

func contextOnly(r *http.Request) {
	// Safe - ctx carries no argv; command and args are constants
	exec.CommandContext(r.Context(), "git", "rev-parse", "--show-toplevel").Run()
}
`}, 0, gosec.NewConfig()},
	{[]string{`
package main

import (
	"net/http"
	"os/exec"
)

func contextAndTaintedArg(r *http.Request) {
	// Unsafe - user-controlled argument
	ref := r.URL.Query().Get("ref")
	exec.CommandContext(r.Context(), "git", "checkout", ref).Run()
}
`}, 1, gosec.NewConfig()},
	{[]string{`
package main

import (
	"net/http"
	"os/exec"
)

func contextAndTaintedName(r *http.Request) {
	// Unsafe - user-controlled command name
	bin := r.URL.Query().Get("bin")
	exec.CommandContext(r.Context(), bin, "--version").Run()
}
`}, 1, gosec.NewConfig()},
}
