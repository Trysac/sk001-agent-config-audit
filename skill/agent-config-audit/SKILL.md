---
name: agent-config-audit
description: "Audit .claude/settings*.json, Codex and Cursor agent configs for broad allow rules, missing deny rules and secrets in approved commands; propose a minimal patch. Use when sharing a repo, after a leak, or when reviewing agent permission settings."
metadata:
  version: "1.0.0"
---

# Agent config audit (lite)

Review the permission configuration of a coding agent and propose the smallest patch that closes the risk. The lite edition checks Claude Code settings files (rules R01 to R05) with a shell script; it needs no build step.

## When to use

- "Review my settings.json for Claude Code" or "are my permissions too broad?"
- "I pasted a token into an approved command, what now?"
- "Harden the permissions of this repo before I share it."

Use it only on configuration you own. It is a static check: it never runs the commands it reads.

## When NOT to use

- Auditing a third-party skill folder before installing it: use skill-supply-guard, which looks at SKILL.md and scripts rather than permission rules.
- Reviewing `.mcp.json` or an MCP server's design: use mcp-security-review; MCP servers are not covered by rules R01 to R05.
- Hunting for secrets in git history, CI variables or cloud provider configuration: use a dedicated secret scanner such as gitleaks or trufflehog.
- Codex or Cursor configs with the lite edition: the script reads Claude Code settings only, so a clean run on those files means nothing.
- Deciding which tools an agent should have in the first place: build a threat model (agent-threat-model) before tightening rules.

## Flow

1. Locate the config files: project (`.claude/settings.json`), local (`.claude/settings.local.json`) and user level. Ask the user for the path of the user-level file; do not guess it.
2. Run `sh scripts/audit.sh <file>` for each file. It prints one finding per line: id, severity, line, evidence.
3. Group findings by risk: execution (R01, R02), exfiltration (R03), secret exposure (R04, R05).
4. Propose a minimal patch as a diff. Replace each broad rule with the narrowest command the user actually needs. Do not apply it.
5. Ask the user to confirm each change one at a time.
6. If R05 fired, a secret is exposed: follow `references/rotation-plan.md` before anything else. Revoke first, tidy up after.
7. Run the script again and confirm no critical or high findings remain.

## Rules covered

| Id | Severity | What |
|---|---|---|
| SK001-R01 | high | unscoped allow (`Bash`, `Bash(*)`) |
| SK001-R02 | high | arbitrary interpreter allowed (`python -c`, `bash`, `sh`) |
| SK001-R03 | high / medium | network tool or `WebFetch` allowed without a domain |
| SK001-R04 | medium | no deny rule for env files, `~/.ssh`, `~/.aws`, `*.pem` |
| SK001-R05 | critical | secret inside an approved command (value masked in output) |

Details, examples and fixes are in `references/rules.md`.

## Running the script

```
sh scripts/audit.sh path/to/settings-file
```

Output is tab separated: `SK001-R01<TAB>high<TAB>4<TAB>Bash(*)`. Exit code 0 means clean, 1 means findings, 2 means the file could not be read or is not valid JSON. Secrets are always masked to their first four characters plus `****`.

## Output to give the user

1. A short table of findings (id, severity, line, evidence).
2. A diff proposal per finding, marked as a proposal.
3. For R05, the rotation steps in order.

## Limits

- Lite checks Claude Code only and assumes one entry per line style JSON; minified single-line files are read less precisely.
- It does not scan version control history, cloud provider configuration or the Codex and Cursor files. The pro edition covers Codex and Cursor.
- A clean result means these five rules passed, not that the setup is safe.
