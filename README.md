# sk001-agent-config-audit

Static audit of coding-agent permission configs (Claude Code, Codex, Cursor). It finds broad
`allow` rules, missing `deny` rules and secrets in approved commands, and proposes a minimal
patch. Deterministic, offline, stdlib-only Go. It never runs or modifies the files it reads.

## Install

```
go install github.com/Trysac/sk001-agent-config-audit/cmd/agent-config-audit@latest
# or from a clone
go build -o agent-config-audit ./cmd/agent-config-audit
```

## Use it in an agent

The skill is the folder `skill/agent-config-audit/`. Copy it to where your agent looks for skills; for Claude Code:

```sh
git clone --depth 1 https://github.com/Trysac/sk001-agent-config-audit.git
mkdir -p ~/.claude/skills
cp -r sk001-agent-config-audit/skill/agent-config-audit ~/.claude/skills/
```

Start a new session and ask for the task ("Review my settings.json for Claude Code.") or call it by name: `/agent-config-audit`.

## Usage

```
agent-config-audit scan <path> [--harness claude|codex|cursor|auto]
                    [--format json|md] [--fail-on critical|high|medium|low] [--patch]
```

`<path>` is a config file or a project directory. In a directory it reads `.claude/settings.json`,
`.claude/settings.local.json`, `.codex/config.toml`, `.cursor/mcp.json`, `.cursor/rules/*`.

```
$ agent-config-audit scan testdata/token-in-cmd.json
| ID | Severity | Risk | Location | Evidence |
|---|---|---|---|---|
| SK001-R05 | critical | secrets | token-in-cmd.json:5 | `"Bash(curl -H 'Authorization: token ghp_****' ..."` |
```

Rules: R01 unscoped allow, R02 arbitrary interpreter, R03 network without domain, R04 no deny for
secret paths, R05 secret in command (masked), R06 `settings.local.json` tracked in git, R07 bypass
mode on by default, R08 auto-execution without a command list. See [docs/rules.md](docs/rules.md).

## Exit codes

- 0 no findings at or over `--fail-on` (default `high`)
- 1 findings at or over the threshold
- 2 usage or input error (bad flag, unreadable or invalid file, no config found)

## More

- [docs/usage.md](docs/usage.md) CLI reference and JSON schema
- [docs/rules.md](docs/rules.md) every rule with examples and fixes
- [docs/process-log.md](docs/process-log.md) how this was built
- [skill/agent-config-audit](skill/agent-config-audit/SKILL.md) free lite agent skill (shell scripts, no build)

Run `sh scripts/check.sh` to build, test and verify everything. MIT licensed.
