package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Options controls a scan.
type Options struct {
	Harness string // auto, claude, codex, cursor
}

const (
	kClaude      = "claude"
	kCodex       = "codex"
	kCursorMCP   = "cursor-mcp"
	kCursorRules = "cursor-rules"
)

type target struct{ abs, rel, kind string }

func harnessOf(kind string) string {
	switch kind {
	case kClaude:
		return "claude"
	case kCodex:
		return "codex"
	}
	return "cursor"
}

func kindOfFile(path, harness string) string {
	base := strings.ToLower(filepath.Base(path))
	ext := filepath.Ext(base)
	inCursor := strings.Contains(filepath.ToSlash(path), ".cursor/")
	switch harness {
	case "claude":
		return kClaude
	case "codex":
		return kCodex
	case "cursor":
		if ext == ".json" {
			return kCursorMCP
		}
		return kCursorRules
	}
	switch {
	case ext == ".toml":
		return kCodex
	case ext == ".json" && (base == "mcp.json" || inCursor):
		return kCursorMCP
	case ext == ".json":
		return kClaude
	}
	return kCursorRules
}

func discover(root string) ([]target, error) {
	var out []target
	add := func(rel, kind string) {
		abs := filepath.Join(root, filepath.FromSlash(rel))
		if st, err := os.Stat(abs); err == nil && !st.IsDir() {
			out = append(out, target{abs, rel, kind})
		}
	}
	add(".claude/settings.json", kClaude)
	add(".claude/settings.local.json", kClaude)
	add(".codex/config.toml", kCodex)
	add(".cursor/mcp.json", kCursorMCP)
	add(".cursorrules", kCursorRules)
	switch filepath.Base(root) {
	case ".claude":
		add("settings.json", kClaude)
		add("settings.local.json", kClaude)
	case ".codex":
		add("config.toml", kCodex)
	case ".cursor":
		add("mcp.json", kCursorMCP)
	}
	rulesDir := filepath.Join(root, ".cursor", "rules")
	if ents, err := os.ReadDir(rulesDir); err == nil {
		for _, e := range ents {
			if !e.IsDir() {
				add(".cursor/rules/"+e.Name(), kCursorRules)
			}
		}
	}
	if filepath.Base(root) == "rules" && filepath.Base(filepath.Dir(root)) == ".cursor" {
		if ents, err := os.ReadDir(root); err == nil {
			for _, e := range ents {
				if !e.IsDir() {
					add(e.Name(), kCursorRules)
				}
			}
		}
	}
	return out, nil
}

func splitLines(raw []byte) []string {
	s := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(s, "\n")
	if len(lines) > 1 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines
}

// Scan audits the file or directory at path.
func Scan(path string, opt Options) (*Report, error) {
	if opt.Harness == "" {
		opt.Harness = "auto"
	}
	switch opt.Harness {
	case "auto", "claude", "codex", "cursor":
	default:
		return nil, inputErr("unknown harness: " + opt.Harness)
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, inputErr("cannot read " + path + ": no such file or directory")
	}
	abs, _ := filepath.Abs(path)
	var targets []target
	root := abs
	if st.IsDir() {
		all, _ := discover(abs)
		for _, t := range all {
			if opt.Harness == "auto" || harnessOf(t.kind) == opt.Harness {
				targets = append(targets, t)
			}
		}
		if len(targets) == 0 {
			return nil, inputErr("no agent config files found in " + path)
		}
	} else {
		root = filepath.Dir(abs)
		targets = []target{{abs, filepath.Base(abs), kindOfFile(path, opt.Harness)}}
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].rel < targets[j].rel })

	rep := &Report{Tool: "agent-config-audit", Version: Version, Files: []string{}, Findings: []Finding{}}
	var infos []*claudeInfo
	for _, t := range targets {
		raw, err := os.ReadFile(t.abs)
		if err != nil {
			return nil, inputErr("cannot read " + t.rel + ": " + err.Error())
		}
		if bytes.IndexByte(raw, 0) >= 0 {
			return nil, inputErr(t.rel + ": binary file, not a text config")
		}
		lines := splitLines(raw)
		rep.Files = append(rep.Files, t.rel)
		switch t.kind {
		case kClaude:
			info, err := analyzeClaude(t.rel, raw, lines, &rep.Findings)
			if err != nil {
				return nil, err
			}
			infos = append(infos, info)
		case kCodex:
			if err := analyzeCodex(t.rel, lines, &rep.Findings); err != nil {
				return nil, err
			}
		case kCursorMCP:
			if err := analyzeCursorMCP(t.rel, raw, lines, &rep.Findings); err != nil {
				return nil, err
			}
		case kCursorRules:
			analyzeCursorRules(t.rel, lines, &rep.Findings)
		}
		scanSecrets(t.rel, lines, &rep.Findings)
	}
	checkDeny(infos, &rep.Findings)
	checkTracked(root, infos, &rep.Findings)
	rep.finalize()
	return rep, nil
}

// checkTracked reports settings.local.json files listed in .git/index at the
// scan root. It only reads the index bytes; git is never executed.
func checkTracked(root string, infos []*claudeInfo, out *[]Finding) {
	idx, err := os.ReadFile(filepath.Join(root, ".git", "index"))
	if err != nil {
		return
	}
	for _, in := range infos {
		if !in.local {
			continue
		}
		if !bytes.Contains(idx, []byte(in.rel)) {
			continue
		}
		*out = append(*out, Finding{
			ID: "SK001-R06", Severity: Medium, Category: "secrets", File: in.rel, Line: 1,
			Evidence: in.rel + " is listed in .git/index",
			Message:  "Local settings are versioned; they usually hold personal approvals and tokens. Untrack and ignore them.",
			Patch:    makePatch(".gitignore", 1, nil, []string{in.rel}) + "\n# then run: git rm --cached " + in.rel,
		})
	}
}
