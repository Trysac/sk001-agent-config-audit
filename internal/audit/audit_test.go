package audit

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const td = "../../testdata/"

func ids(r *Report) []string {
	var out []string
	for _, f := range r.Findings {
		out = append(out, f.ID)
	}
	return out
}

func scan(t *testing.T, p string) *Report {
	t.Helper()
	r, err := Scan(td+p, Options{})
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return r
}

func has(r *Report, id string) bool {
	for _, f := range r.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestRulePositives(t *testing.T) {
	cases := []struct{ file, id, sev string }{
		{"allow-wildcard.json", "SK001-R01", High},
		{"allow-bare-bash.json", "SK001-R01", High},
		{"allow-interp.json", "SK001-R02", High},
		{"allow-net.json", "SK001-R03", High},
		{"no-deny.json", "SK001-R04", Medium},
		{"partial-deny.json", "SK001-R04", Medium},
		{"token-in-cmd.json", "SK001-R05", Critical},
		{"bypass.json", "SK001-R07", High},
		{"codex-auto.toml", "SK001-R08", High},
		{"codex-sandbox.toml", "SK001-R07", High},
		{"cursor-mcp", "SK001-R08", High},
		{"cursor-rules", "SK001-R08", High},
	}
	for _, c := range cases {
		r := scan(t, c.file)
		found := false
		for _, f := range r.Findings {
			if f.ID == c.id && f.Severity == c.sev {
				found = true
				if f.File == "" || f.Line < 1 || f.Patch == "" || f.Evidence == "" {
					t.Errorf("%s %s: incomplete finding %+v", c.file, c.id, f)
				}
			}
		}
		if !found {
			t.Errorf("%s: expected %s (%s), got %v", c.file, c.id, c.sev, ids(r))
		}
	}
}

func TestRuleNegatives(t *testing.T) {
	for _, p := range []string{"clean.json", "allow-interp-neg.json", "allow-net-neg.json", "codex-safe.toml", "cursor-safe", "project"} {
		if r := scan(t, p); len(r.Findings) != 0 {
			t.Errorf("%s: expected no findings, got %v", p, ids(r))
		}
	}
	if has(scan(t, "allow-wildcard.json"), "SK001-R04") {
		t.Error("deny present: R04 must not fire")
	}
	if has(scan(t, "allow-interp.json"), "SK001-R01") {
		t.Error("interpreter rule must not double as R01")
	}
}

func TestInterpreterAndNetworkVariants(t *testing.T) {
	cases := map[string]string{
		"Bash(python -c:*)": "SK001-R02", "Bash(node -e:*)": "SK001-R02", "Bash(eval:*)": "SK001-R02",
		"Bash(curl:*)": "SK001-R03", "Bash(nc:*)": "SK001-R03", "Bash(curl example.com:*)": "",
		"Bash(*)": "SK001-R01", "Bash(git status:*)": "", "Read(./src/**)": "", "*": "SK001-R01",
		"Bash(python -m pytest:*)": "", "WebFetch(*)": "SK001-R03",
	}
	for entry, want := range cases {
		var out []Finding
		checkAllow("x.json", entry, 1, `"`+entry+`"`, &out)
		got := ""
		if len(out) > 0 {
			got = out[0].ID
		}
		if got != want {
			t.Errorf("%s: got %q want %q", entry, got, want)
		}
	}
}

func TestSecretMasking(t *testing.T) {
	r := scan(t, "token-in-cmd.json")
	for _, f := range r.Findings {
		if strings.Contains(f.Evidence+f.Patch+f.Message, "EXAMPLE0000") {
			t.Errorf("secret leaked: %+v", f)
		}
	}
	if !strings.Contains(r.Findings[0].Evidence, "ghp_****") {
		t.Errorf("mask missing: %s", r.Findings[0].Evidence)
	}
	if Mask("abc") != "****" || Mask("ghp_secretvalue") != "ghp_****" {
		t.Error("Mask contract broken")
	}
	for _, s := range []string{"AKIAIOSFODNN7EXAMPLE", "sk-abcdefghijklmnopqrstuvwxyz", "xoxb-1234567890-abc"} {
		if _, ok := maskLine(`"Bash(echo ` + s + `)"`); !ok {
			t.Errorf("pattern missed %s", s)
		}
	}
	if _, ok := maskLine(`"Bash(git status:*)"`); ok {
		t.Error("false positive on plain command")
	}
}

func TestLocalTracked(t *testing.T) {
	dir := t.TempDir()
	src, _ := os.ReadFile(td + "local-tracked/.claude/settings.local.json")
	os.MkdirAll(filepath.Join(dir, ".claude"), 0o755)
	os.MkdirAll(filepath.Join(dir, ".git"), 0o755)
	os.WriteFile(filepath.Join(dir, ".claude", "settings.local.json"), src, 0o644)
	r, err := Scan(dir, Options{})
	if err != nil || has(r, "SK001-R06") {
		t.Fatalf("untracked must be clean: %v %v", err, ids(r))
	}
	idx := append([]byte("DIRC\x00\x00\x00\x02"), []byte(".claude/settings.local.json\x00")...)
	os.WriteFile(filepath.Join(dir, ".git", "index"), idx, 0o644)
	r, _ = Scan(dir, Options{})
	if !has(r, "SK001-R06") {
		t.Fatalf("tracked must report R06: %v", ids(r))
	}
}

func TestInputErrors(t *testing.T) {
	for _, p := range []string{"invalid.json", "bad-types.json", "codex-invalid.toml", "empty", "missing.json"} {
		_, err := Scan(td+p, Options{})
		var ie *InputError
		if !errors.As(err, &ie) {
			t.Errorf("%s: expected InputError, got %v", p, err)
		}
	}
	if _, err := Scan(td+"clean.json", Options{Harness: "vim"}); err == nil {
		t.Error("unknown harness must fail")
	}
}

func TestDeterministicAndSorted(t *testing.T) {
	a := scan(t, "allow-interp.json").JSON()
	b := scan(t, "allow-interp.json").JSON()
	if !bytes.Equal(a, b) {
		t.Error("two runs differ")
	}
	r := scan(t, "allow-net.json")
	for i := 1; i < len(r.Findings); i++ {
		if r.Findings[i-1].Line > r.Findings[i].Line {
			t.Error("findings not sorted by line")
		}
	}
	if scan(t, "allow-net.json").Markdown() != scan(t, "allow-net.json").Markdown() {
		t.Error("markdown not deterministic")
	}
}

func TestThreshold(t *testing.T) {
	r := scan(t, "no-deny.json")
	if r.Exceeds(High) || !r.Exceeds(Medium) {
		t.Error("threshold logic wrong for a medium finding")
	}
	if !scan(t, "token-in-cmd.json").Exceeds(High) {
		t.Error("critical must exceed high")
	}
}

func TestToolSpecParsing(t *testing.T) {
	if cmd, rest := cmdWords("/usr/bin/python3 -c:*"); cmd != "python3" || rest != "-c" {
		t.Errorf("got %q %q", cmd, rest)
	}
	if !isWildSpec(":*") || isWildSpec("git status:*") {
		t.Error("isWildSpec")
	}
}
