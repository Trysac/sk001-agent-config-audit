package e2e

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

var bin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "aca")
	if err != nil {
		panic(err)
	}
	bin = filepath.Join(dir, "aca.exe")
	cmd := exec.Command("go", "build", "-o", bin, "../cmd/agent-config-audit")
	if out, err := cmd.CombinedOutput(); err != nil {
		panic(string(out))
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func run(args ...string) (string, string, int) {
	cmd := exec.Command(bin, args...)
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	err := cmd.Run()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	}
	return so.String(), se.String(), code
}

const td = "../testdata/"

func TestExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		code int
	}{
		{[]string{"scan", td + "allow-wildcard.json"}, 1},
		{[]string{"scan", td + "no-deny.json"}, 0},
		{[]string{"scan", td + "no-deny.json", "--fail-on", "medium"}, 1},
		{[]string{"scan", td + "token-in-cmd.json", "--format", "json"}, 1},
		{[]string{"scan", td + "clean.json"}, 0},
		{[]string{"scan", td + "codex-auto.toml"}, 1},
		{[]string{"scan", td + "invalid.json"}, 2},
		{[]string{"scan", td + "empty"}, 2},
		{[]string{"scan"}, 2},
		{[]string{"scan", td + "clean.json", "--format", "xml"}, 2},
		{[]string{"scan", td + "clean.json", "--bogus"}, 2},
		{[]string{"scan", td + "clean.json", "--fail-on", "urgent"}, 2},
		{[]string{"--version"}, 0},
		{[]string{"--help"}, 0},
	}
	for _, c := range cases {
		if _, _, code := run(c.args...); code != c.code {
			t.Errorf("%v: exit %d want %d", c.args, code, c.code)
		}
	}
}

func TestJSONSchema(t *testing.T) {
	out, _, _ := run("scan", td+"allow-wildcard.json", "--format", "json")
	var rep struct {
		Tool     string `json:"tool"`
		Findings []map[string]any
		Summary  map[string]int
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Tool != "agent-config-audit" || len(rep.Findings) != 1 || rep.Summary["total"] != 1 {
		t.Fatalf("unexpected report: %s", out)
	}
	for _, k := range []string{"id", "severity", "category", "file", "line", "evidence", "message", "patch"} {
		if _, ok := rep.Findings[0][k]; !ok {
			t.Errorf("missing key %s", k)
		}
	}
}

func TestDeterminismAndMasking(t *testing.T) {
	a, _, _ := run("scan", td+"token-in-cmd.json", "--format", "json")
	b, _, _ := run("scan", td+"token-in-cmd.json", "--format", "json")
	if a != b {
		t.Error("output differs between runs")
	}
	md, _, _ := run("scan", td+"token-in-cmd.json")
	if strings.Contains(md+a, "EXAMPLE0000") || !strings.Contains(md, "ghp_****") || !strings.Contains(md, "Rotation plan") {
		t.Errorf("masking or rotation plan wrong:\n%s", md)
	}
}

func TestPatchAndDirectory(t *testing.T) {
	out, _, code := run("scan", td+"allow-wildcard.json", "--patch")
	if code != 1 || !strings.Contains(out, "--- a/allow-wildcard.json") || !strings.Contains(out, "-      \"Bash(*)\",") {
		t.Errorf("patch output wrong (%d):\n%s", code, out)
	}
	_, _, code = run("scan", td+"project")
	if code != 0 {
		t.Errorf("project dir should be clean, exit %d", code)
	}
	out, _, code = run("scan", td+"cursor-mcp", "--harness", "cursor", "--format", "json")
	if code != 1 || !strings.Contains(out, ".cursor/mcp.json") {
		t.Errorf("cursor scan wrong (%d): %s", code, out)
	}
}

func TestDoesNotModifyInputs(t *testing.T) {
	before, _ := os.ReadFile(td + "allow-wildcard.json")
	run("scan", td+"allow-wildcard.json", "--patch")
	after, _ := os.ReadFile(td + "allow-wildcard.json")
	if !bytes.Equal(before, after) {
		t.Error("input file modified")
	}
}
