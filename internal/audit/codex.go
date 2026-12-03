package audit

import (
	"fmt"
	"strings"
)

func stripTomlComment(s string) string {
	inQ := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			if i == 0 || s[i-1] != '\\' {
				inQ = !inQ
			}
		case '#':
			if !inQ {
				return s[:i]
			}
		}
	}
	return s
}

func tomlDepth(s string) int {
	d, inQ := 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' && (i == 0 || s[i-1] != '\\') {
			inQ = !inQ
			continue
		}
		if inQ {
			continue
		}
		if c == '[' || c == '{' {
			d++
		} else if c == ']' || c == '}' {
			d--
		}
	}
	return d
}

func analyzeCodex(rel string, lines []string, out *[]Finding) error {
	depth := 0
	for i, raw := range lines {
		line := strings.TrimSpace(stripTomlComment(raw))
		if depth > 0 {
			depth += tomlDepth(line)
			continue
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			continue
		}
		eq := strings.Index(line, "=")
		if eq <= 0 {
			return inputErr(fmt.Sprintf("%s:%d: invalid TOML line", rel, i+1))
		}
		key := strings.Trim(strings.TrimSpace(line[:eq]), `"`)
		val := strings.TrimSpace(line[eq+1:])
		if val == "" {
			return inputErr(fmt.Sprintf("%s:%d: missing value for %q", rel, i+1, key))
		}
		if !strings.HasPrefix(val, `"""`) && strings.Count(val, `"`)%2 == 1 {
			return inputErr(fmt.Sprintf("%s:%d: unterminated string", rel, i+1))
		}
		depth = tomlDepth(val)
		if depth < 0 {
			return inputErr(fmt.Sprintf("%s:%d: unbalanced brackets", rel, i+1))
		}
		sv := strings.Trim(val, `"'`)
		ln := i + 1
		switch {
		case key == "approval_policy" && sv == "never":
			*out = append(*out, Finding{
				ID: "SK001-R08", Severity: High, Category: "execution", File: rel, Line: ln,
				Evidence: strings.TrimSpace(raw),
				Message:  "Codex runs commands without ever asking and no command allow-list limits it.",
				Patch:    makePatch(rel, ln, []string{raw}, []string{`approval_policy = "on-request"`}),
			})
		case key == "sandbox_mode" && sv == "danger-full-access":
			*out = append(*out, Finding{
				ID: "SK001-R07", Severity: High, Category: "execution", File: rel, Line: ln,
				Evidence: strings.TrimSpace(raw),
				Message:  "The sandbox is disabled by default: commands get full access to the machine.",
				Patch:    makePatch(rel, ln, []string{raw}, []string{`sandbox_mode = "workspace-write"`}),
			})
		}
	}
	if depth != 0 {
		return inputErr(rel + ": unbalanced brackets at end of file")
	}
	return nil
}
