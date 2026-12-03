package audit

import (
	"regexp"
	"sort"
	"strings"
)

type secretPattern struct {
	re    *regexp.Regexp
	group int // capture group holding the secret value (0 = whole match)
}

var secretPatterns = []secretPattern{
	{regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{16,}`), 0},
	{regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`), 0},
	{regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`), 0},
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{20,}`), 0},
	{regexp.MustCompile(`xox[baprs]-[A-Za-z0-9\-]{10,}`), 0},
	{regexp.MustCompile(`AIza[0-9A-Za-z_\-]{30,}`), 0},
	{regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), 0},
	{regexp.MustCompile(`(?i)bearer\s+([A-Za-z0-9._\-]{16,})`), 1},
	{regexp.MustCompile(`://[^/\s:@"']+:([^/\s@"']{3,})@`), 1},
	{regexp.MustCompile(`(?i)(?:token|secret|passw(?:or)?d|api[_-]?key)["']?\s*[=:]\s*["']?([A-Za-z0-9._/+\-]{8,})`), 1},
}

// Mask hides a secret: first 4 characters followed by "****".
func Mask(s string) string {
	if len(s) <= 4 {
		return "****"
	}
	return s[:4] + "****"
}

// maskLine returns the line with every detected secret masked and whether
// any secret was found.
func maskLine(line string) (string, bool) {
	var secrets []string
	for _, p := range secretPatterns {
		for _, m := range p.re.FindAllStringSubmatch(line, -1) {
			if p.group < len(m) && m[p.group] != "" {
				secrets = append(secrets, m[p.group])
			}
		}
	}
	if len(secrets) == 0 {
		return line, false
	}
	sort.Slice(secrets, func(i, j int) bool {
		if len(secrets[i]) != len(secrets[j]) {
			return len(secrets[i]) > len(secrets[j])
		}
		return secrets[i] < secrets[j]
	})
	out := line
	for _, s := range secrets {
		out = strings.ReplaceAll(out, s, Mask(s))
	}
	return out, true
}

func scanSecrets(rel string, lines []string, out *[]Finding) {
	for i, line := range lines {
		masked, ok := maskLine(line)
		if !ok {
			continue
		}
		ev := strings.TrimSpace(masked)
		*out = append(*out, Finding{
			ID: "SK001-R05", Severity: Critical, Category: "secrets",
			File: rel, Line: i + 1, Evidence: ev,
			Message: "Secret stored in an approved command or agent config; treat it as leaked: revoke and rotate it.",
			Patch:   makePatch(rel, i+1, []string{masked}, []string{"<remove this line; read the secret from the environment of the tool instead>"}),
		})
	}
}
