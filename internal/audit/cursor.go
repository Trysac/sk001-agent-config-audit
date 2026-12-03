package audit

import (
	"regexp"
	"strings"
)

var cursorAutoRe = regexp.MustCompile(`(?i)(yolo mode|(always|automatically|auto)[ -]+(run|execute|approve)[a-z ]{0,30}(commands?|tools?)[a-z ]{0,30}(without|no)\s+(asking|confirmation|approval|prompt)|(run|execute)\s+(all\s+)?(shell\s+)?commands?\s+without\s+(asking|confirmation|approval)|skip\s+(all\s+)?(confirmations?|approvals?))`)

func analyzeCursorRules(rel string, lines []string, out *[]Finding) {
	for i, line := range lines {
		if cursorAutoRe.MatchString(line) {
			*out = append(*out, Finding{
				ID: "SK001-R08", Severity: High, Category: "execution", File: rel, Line: i + 1,
				Evidence: strings.TrimSpace(line),
				Message:  "Rule tells the agent to auto-execute without confirmation and no command list bounds it.",
				Patch:    makePatch(rel, i+1, []string{line}, []string{"Ask for confirmation before running any command not in the approved list."}),
			})
		}
	}
}

func analyzeCursorMCP(rel string, raw []byte, lines []string, out *[]Finding) error {
	obj, err := parseJSONObject(rel, raw)
	if err != nil {
		return err
	}
	servers, _ := obj["mcpServers"].(map[string]any)
	for _, k := range []string{"autoApprove", "alwaysAllow"} {
		cur := 1
		for _, name := range sortedKeys(servers) {
			srv, _ := servers[name].(map[string]any)
			v, ok := srv[k]
			if !ok || !autoAll(v) {
				continue
			}
			ln := findLine(lines, k, cur)
			if ln == 0 {
				ln = 1
			}
			cur = ln + 1
			*out = append(*out, Finding{
				ID: "SK001-R08", Severity: High, Category: "execution", File: rel, Line: ln,
				Evidence: strings.TrimSpace(lines[ln-1]) + " (server " + name + ")",
				Message:  "MCP server tools are auto-approved without a restricted list.",
				Patch:    makePatch(rel, ln, []string{lines[ln-1]}, []string{indentOf(lines[ln-1]) + `"` + k + `": []`}),
			})
		}
	}
	return nil
}

func autoAll(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case []any:
		for _, e := range t {
			if s, ok := e.(string); ok && s == "*" {
				return true
			}
		}
	}
	return false
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}
