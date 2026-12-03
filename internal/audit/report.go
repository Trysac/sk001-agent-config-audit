package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// JSON renders the report as indented, stable JSON.
func (r *Report) JSON() []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	_ = enc.Encode(r)
	return buf.Bytes()
}

func esc(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", `\|`), "`", "'")
}

// Patch renders only the suggested diff hunks.
func (r *Report) PatchText() string {
	var b strings.Builder
	for _, f := range r.Findings {
		b.WriteString("# " + f.ID + " " + f.File + ":" + fmt.Sprint(f.Line) + "\n")
		b.WriteString(f.Patch + "\n")
	}
	return b.String()
}

// Markdown renders the report for humans.
func (r *Report) Markdown() string {
	var b strings.Builder
	b.WriteString("# agent-config-audit report\n\n")
	fmt.Fprintf(&b, "Scanned %d file(s): %s\n\n", len(r.Files), strings.Join(r.Files, ", "))
	s := r.Summary
	fmt.Fprintf(&b, "Summary: %d finding(s) - critical %d, high %d, medium %d, low %d\n\n", s.Total, s.Critical, s.High, s.Medium, s.Low)
	if s.Total == 0 {
		b.WriteString("No findings.\n")
		return b.String()
	}
	b.WriteString("| ID | Severity | Risk | Location | Evidence |\n|---|---|---|---|---|\n")
	hasSecret := false
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "| %s | %s | %s | %s:%d | `%s` |\n", f.ID, f.Severity, f.Category, f.File, f.Line, esc(f.Evidence))
		if f.ID == "SK001-R05" {
			hasSecret = true
		}
	}
	b.WriteString("\n## Why and proposed patch\n\n")
	for _, f := range r.Findings {
		fmt.Fprintf(&b, "### %s %s:%d\n\n%s\n\n```diff\n%s\n```\n\n", f.ID, f.File, f.Line, f.Message, f.Patch)
	}
	b.WriteString("Patches are proposals only; nothing was modified. Confirm each change before applying it.\n")
	if hasSecret {
		b.WriteString("\n## Rotation plan\n\n1. Revoke the exposed token at its provider now.\n2. Issue a new one and store it outside the repo.\n3. Remove the value from the config and from shell history and logs.\n4. Check version control history for the old value and clean it if present.\n")
	}
	return b.String()
}
