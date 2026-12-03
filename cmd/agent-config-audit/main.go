// Command agent-config-audit audits agent configs for broad permissions and secrets.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Trysac/sk001-agent-config-audit/internal/audit"
)

const usage = `agent-config-audit scan <path> [--harness claude|codex|cursor|auto] [--format json|md] [--fail-on critical|high|medium|low] [--patch]
agent-config-audit --version | --help

Exit codes: 0 no findings at or over the threshold, 1 findings, 2 usage or input error.
`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func fail(stderr io.Writer, msg string) int {
	fmt.Fprintln(stderr, "error: "+msg)
	return 2
}

func run(args []string, stdout, stderr io.Writer) int {
	format, harness, failOn := "md", "auto", "high"
	patch := false
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func(name string) (string, bool) {
			if strings.HasPrefix(a, name+"=") {
				return a[len(name)+1:], true
			}
			if a == name {
				if i+1 >= len(args) {
					return "", false
				}
				i++
				return args[i], true
			}
			return "", false
		}
		switch {
		case a == "--help" || a == "-h":
			fmt.Fprint(stdout, usage)
			return 0
		case a == "--version":
			fmt.Fprintln(stdout, "agent-config-audit "+audit.Version)
			return 0
		case a == "--patch":
			patch = true
		case a == "--format" || strings.HasPrefix(a, "--format="):
			v, ok := val("--format")
			if !ok {
				return fail(stderr, "--format needs a value")
			}
			format = v
		case a == "--harness" || strings.HasPrefix(a, "--harness="):
			v, ok := val("--harness")
			if !ok {
				return fail(stderr, "--harness needs a value")
			}
			harness = v
		case a == "--fail-on" || strings.HasPrefix(a, "--fail-on="):
			v, ok := val("--fail-on")
			if !ok {
				return fail(stderr, "--fail-on needs a value")
			}
			failOn = v
		case strings.HasPrefix(a, "-"):
			return fail(stderr, "unknown flag "+a+"\n"+usage)
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) != 2 || pos[0] != "scan" {
		return fail(stderr, "expected: scan <path>\n"+usage)
	}
	if format != "json" && format != "md" {
		return fail(stderr, "--format must be json or md")
	}
	if audit.Rank(failOn) == 0 {
		return fail(stderr, "--fail-on must be critical, high, medium or low")
	}
	rep, err := audit.Scan(pos[1], audit.Options{Harness: harness})
	if err != nil {
		var ie *audit.InputError
		if errors.As(err, &ie) {
			return fail(stderr, ie.Msg)
		}
		return fail(stderr, err.Error())
	}
	switch {
	case patch:
		fmt.Fprint(stdout, rep.PatchText())
	case format == "json":
		stdout.Write(rep.JSON())
	default:
		fmt.Fprint(stdout, rep.Markdown())
	}
	if rep.Exceeds(failOn) {
		return 1
	}
	return 0
}
