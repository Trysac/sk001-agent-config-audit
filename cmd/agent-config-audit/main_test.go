package main

import (
	"bytes"
	"strings"
	"testing"
)

const td = "../../testdata/"

func TestRunExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		code int
		out  string
		err  string
	}{
		{[]string{"scan", td + "allow-wildcard.json"}, 1, "", ""},
		{[]string{"scan", td + "no-deny.json"}, 0, "", ""},
		{[]string{"scan", td + "no-deny.json", "--fail-on", "medium"}, 1, "", ""},
		{[]string{"scan", td + "no-deny.json", "--fail-on=medium"}, 1, "", ""},
		{[]string{"scan", td + "token-in-cmd.json", "--format", "json"}, 1, "{", ""},
		{[]string{"scan", td + "token-in-cmd.json", "--format=json"}, 1, "{", ""},
		{[]string{"scan", td + "clean.json"}, 0, "", ""},
		{[]string{"scan", td + "codex-auto.toml", "--harness", "codex"}, 1, "", ""},
		{[]string{"scan", td + "cursor-mcp", "--harness=cursor", "--format", "json"}, 1, "{", ""},
		{[]string{"scan", td + "allow-wildcard.json", "--patch"}, 1, "", ""},
		{[]string{"scan", td + "invalid.json"}, 2, "", "error:"},
		{[]string{"scan", td + "empty"}, 2, "", "error:"},
		{[]string{"scan", td + "clean.json", "--harness", "vim"}, 2, "", "error:"},
		{[]string{"scan"}, 2, "", "expected: scan <path>"},
		{[]string{"scan", td + "clean.json", "--format", "xml"}, 2, "", "--format must be"},
		{[]string{"scan", td + "clean.json", "--bogus"}, 2, "", "unknown flag --bogus"},
		{[]string{"scan", td + "clean.json", "--fail-on", "urgent"}, 2, "", "--fail-on must be"},
		{[]string{"scan", td + "clean.json", "--format"}, 2, "", "--format needs a value"},
		{[]string{"scan", td + "clean.json", "--harness"}, 2, "", "--harness needs a value"},
		{[]string{"scan", td + "clean.json", "--fail-on"}, 2, "", "--fail-on needs a value"},
		{[]string{"--version"}, 0, "agent-config-audit ", ""},
		{[]string{"--help"}, 0, "Exit codes:", ""},
	}
	for _, c := range cases {
		var so, se bytes.Buffer
		code := run(c.args, &so, &se)
		if code != c.code {
			t.Errorf("%v: exit %d want %d (stderr %q)", c.args, code, c.code, se.String())
		}
		if !strings.Contains(so.String(), c.out) || !strings.Contains(se.String(), c.err) {
			t.Errorf("%v: stdout %q / stderr %q, want %q / %q", c.args, so.String(), se.String(), c.out, c.err)
		}
	}
}
