package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

var toolSpecRe = regexp.MustCompile(`^([A-Za-z0-9_*.\-]+)(?:\((.*)\))?$`)

// interpreters whose unrestricted use allows arbitrary code execution.
var interpreters = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "dash": true, "ksh": true, "fish": true,
	"python": true, "python2": true, "python3": true, "node": true, "deno": true, "bun": true,
	"perl": true, "ruby": true, "php": true, "lua": true, "powershell": true, "pwsh": true,
	"cmd": true, "eval": true, "exec": true, "xargs": true, "env": true, "sudo": true,
}

var networkTools = map[string]bool{
	"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true,
	"telnet": true, "ssh": true, "scp": true, "ftp": true, "socat": true,
}

var domainRe = regexp.MustCompile(`(?i)://|[a-z0-9\-]+\.[a-z]{2,}`)

type claudeInfo struct {
	rel      string
	denies   []string
	permLine int
	local    bool
}

func jsonQuote(s string) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSpace(buf.String())
}

// findLine returns the 1-based line >= from that contains needle (JSON
// quoted first, raw second), or 0 when absent.
func findLine(lines []string, needle string, from int) int {
	if from < 1 {
		from = 1
	}
	q := jsonQuote(needle)
	for _, cand := range []string{q, needle} {
		for i := from - 1; i < len(lines); i++ {
			if strings.Contains(lines[i], cand) {
				return i + 1
			}
		}
	}
	return 0
}

func strList(v any, path, rel string) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, inputErr(fmt.Sprintf("%s: %s must be an array of strings", rel, path))
	}
	out := make([]string, 0, len(arr))
	for _, e := range arr {
		s, ok := e.(string)
		if !ok {
			return nil, inputErr(fmt.Sprintf("%s: %s must be an array of strings", rel, path))
		}
		out = append(out, s)
	}
	return out, nil
}

func parseJSONObject(rel string, raw []byte) (map[string]any, error) {
	var root any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, inputErr(fmt.Sprintf("%s: invalid JSON: %v", rel, err))
	}
	obj, ok := root.(map[string]any)
	if !ok {
		return nil, inputErr(fmt.Sprintf("%s: top-level JSON value must be an object", rel))
	}
	return obj, nil
}

func analyzeClaude(rel string, raw []byte, lines []string, out *[]Finding) (*claudeInfo, error) {
	obj, err := parseJSONObject(rel, raw)
	if err != nil {
		return nil, err
	}
	info := &claudeInfo{rel: rel, permLine: 1, local: strings.HasSuffix(rel, "settings.local.json")}
	if l := findLine(lines, "permissions", 1); l > 0 {
		info.permLine = l
	}
	var perms map[string]any
	if p, ok := obj["permissions"]; ok && p != nil {
		perms, ok = p.(map[string]any)
		if !ok {
			return nil, inputErr(rel + ": permissions must be an object")
		}
	}
	allow, err := strList(perms["allow"], "permissions.allow", rel)
	if err != nil {
		return nil, err
	}
	if info.denies, err = strList(perms["deny"], "permissions.deny", rel); err != nil {
		return nil, err
	}
	if _, err = strList(perms["ask"], "permissions.ask", rel); err != nil {
		return nil, err
	}
	cur := findLine(lines, `"allow"`, 1)
	if cur == 0 {
		cur = 1
	}
	for _, entry := range allow {
		ln := findLine(lines, entry, cur)
		if ln == 0 {
			ln = findLine(lines, entry, 1)
		}
		if ln == 0 {
			ln = cur
		}
		cur = ln
		checkAllow(rel, entry, ln, lines[ln-1], out)
	}
	if mode, _ := perms["defaultMode"].(string); mode == "bypassPermissions" {
		ln := findLine(lines, "bypassPermissions", 1)
		addBypass(rel, ln, lines, `"defaultMode": "bypassPermissions"`, `"defaultMode": "default"`, out)
	}
	if b, _ := obj["skipDangerousModePermissionPrompt"].(bool); b {
		ln := findLine(lines, "skipDangerousModePermissionPrompt", 1)
		addBypass(rel, ln, lines, `"skipDangerousModePermissionPrompt": true`, `"skipDangerousModePermissionPrompt": false`, out)
	}
	return info, nil
}

func addBypass(rel string, ln int, lines []string, from, to string, out *[]Finding) {
	if ln == 0 {
		ln = 1
	}
	line := lines[ln-1]
	*out = append(*out, Finding{
		ID: "SK001-R07", Severity: High, Category: "execution", File: rel, Line: ln,
		Evidence: strings.TrimSpace(line),
		Message:  "Permission bypass is enabled by default: the agent runs tools without asking.",
		Patch:    makePatch(rel, ln, []string{line}, []string{strings.Replace(line, from, to, 1)}),
	})
}

func parseToolSpec(entry string) (tool, spec string, hasSpec bool) {
	m := toolSpecRe.FindStringSubmatch(strings.TrimSpace(entry))
	if m == nil {
		return strings.TrimSpace(entry), "", false
	}
	return m[1], strings.TrimSpace(m[2]), strings.Contains(entry, "(")
}

// cmdWords splits a Bash spec such as "python -c:*" into the command word
// and the remaining argument text with the wildcard suffix removed.
func cmdWords(spec string) (cmd, rest string) {
	s := strings.TrimSpace(spec)
	s = strings.TrimSuffix(s, ":*")
	s = strings.TrimSuffix(s, " *")
	s = strings.TrimSpace(s)
	if s == "*" || s == "**" {
		return "", ""
	}
	parts := strings.Fields(s)
	if len(parts) == 0 {
		return "", ""
	}
	cmd = parts[0]
	if i := strings.LastIndexAny(cmd, `/\`); i >= 0 {
		cmd = cmd[i+1:]
	}
	return strings.ToLower(cmd), strings.Join(parts[1:], " ")
}

func checkAllow(rel, entry string, ln int, line string, out *[]Finding) {
	tool, spec, hasSpec := parseToolSpec(entry)
	rep := func(old, nw string) string {
		return makePatch(rel, ln, []string{line}, []string{strings.Replace(line, old, nw, 1)})
	}
	q := jsonQuote(entry)
	add := func(id, sev, cat, msg, patch string) {
		*out = append(*out, Finding{ID: id, Severity: sev, Category: cat, File: rel, Line: ln,
			Evidence: entry, Message: msg, Patch: patch})
	}
	if tool == "*" || (tool == "Bash" && (!hasSpec || isWildSpec(spec))) {
		add("SK001-R01", High, "execution",
			"Unscoped allow rule: every shell command runs without approval.",
			rep(q, `"Bash(git status:*)", "Bash(git diff:*)", "Bash(npm test:*)"`))
		return
	}
	if tool != "Bash" {
		if tool == "WebFetch" && (!hasSpec || isWildSpec(spec)) {
			add("SK001-R03", Medium, "exfiltration",
				"WebFetch is allowed for any domain; data can be sent to arbitrary hosts.",
				rep(q, `"WebFetch(domain:example.com)"`))
		}
		return
	}
	cmd, rest := cmdWords(spec)
	if interpreters[cmd] {
		first := ""
		if f := strings.Fields(rest); len(f) > 0 {
			first = f[0]
		}
		flagged := rest == "" || first == "-c" || first == "-e" || first == "-ec" || first == "-lc" ||
			strings.EqualFold(first, "-command") || strings.EqualFold(first, "/c")
		if flagged {
			add("SK001-R02", High, "execution",
				"Arbitrary interpreter is allowed: any code can run through it without approval.",
				rep(q, `"Bash(`+cmd+` scripts/check.sh)"`))
			return
		}
	}
	if networkTools[cmd] && !domainRe.MatchString(rest) {
		add("SK001-R03", High, "exfiltration",
			"Network tool allowed without a domain; files and secrets can be sent anywhere.",
			rep(q, `"Bash(`+cmd+` https://api.example.com/:*)"`))
	}
}

func isWildSpec(spec string) bool {
	switch strings.TrimSpace(spec) {
	case "", "*", "**", ":*", "*:*":
		return true
	}
	return false
}

var sensitiveDeny = []struct{ key, sub, example string }{
	{".env", ".env", `"Read(./.env*)"`},
	{".ssh", ".ssh", `"Read(~/.ssh/**)"`},
	{".aws", ".aws", `"Read(~/.aws/**)"`},
	{"*.pem", ".pem", `"Read(**/*.pem)"`},
}

func checkDeny(infos []*claudeInfo, out *[]Finding) {
	if len(infos) == 0 {
		return
	}
	var missing []struct{ key, sub, example string }
	for _, s := range sensitiveDeny {
		found := false
		for _, in := range infos {
			for _, d := range in.denies {
				if strings.Contains(d, s.sub) {
					found = true
				}
			}
		}
		if !found {
			missing = append(missing, s)
		}
	}
	if len(missing) == 0 {
		return
	}
	first := infos[0]
	var keys, examples []string
	for _, m := range missing {
		keys = append(keys, m.key)
		examples = append(examples, "      "+m.example+",")
	}
	ev := "no deny rule for: " + strings.Join(keys, ", ")
	removed := []string{}
	added := append([]string{`    "deny": [`}, examples...)
	added = append(added, `    ],`)
	*out = append(*out, Finding{
		ID: "SK001-R04", Severity: Medium, Category: "secrets", File: first.rel, Line: first.permLine,
		Evidence: ev,
		Message:  "Secret-bearing paths are not denied; the agent may read credentials. Add deny rules.",
		Patch:    makePatch(first.rel, first.permLine+1, removed, added),
	})
}
