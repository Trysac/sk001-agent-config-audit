# Usage

## Command

```
agent-config-audit scan <path> [--harness claude|codex|cursor|auto] [--format json|md]
                    [--fail-on critical|high|medium|low] [--patch]
agent-config-audit --version
agent-config-audit --help
```

| Flag | Default | Meaning |
|---|---|---|
| `--harness` | `auto` | restrict a directory scan to one harness; for a single file, force how it is parsed |
| `--format` | `md` | `md` report or stable `json` |
| `--fail-on` | `high` | lowest severity that makes the exit code 1 (`critical` counts as above `high`) |
| `--patch` | off | print only the suggested diff hunks (each preceded by a `# id file:line` comment) |

## What is read

Directory scan: `.claude/settings.json`, `.claude/settings.local.json`, `.codex/config.toml`,
`.cursor/mcp.json`, `.cursorrules`, `.cursor/rules/*`. If the directory itself is named `.claude`,
`.codex` or `.cursor`, the files directly inside are read too (use this for user-level config).
File scan: `.toml` is Codex, `mcp.json` or anything under `.cursor/` is Cursor, other `.json` is Claude Code,
anything else is treated as a Cursor rules file. Paths are printed relative to the scan root with `/`.

The tool never reads environment variables and never expands `~`; pass the path explicitly.
R06 reads only `<root>/.git/index` as bytes; git is not executed.
R04 is evaluated over all Claude settings files together: a deny rule in any of them counts, and the finding
is reported on the first file in sorted order.

## JSON schema

```json
{
  "tool": "agent-config-audit",
  "version": "1.0.0",
  "files": ["allow-wildcard.json"],
  "summary": {"critical": 0, "high": 1, "medium": 0, "low": 0, "total": 1},
  "findings": [
    {
      "id": "SK001-R01",
      "severity": "high",
      "category": "execution",
      "file": "allow-wildcard.json",
      "line": 4,
      "evidence": "Bash(*)",
      "message": "Unscoped allow rule: every shell command runs without approval.",
      "patch": "--- a/allow-wildcard.json\n+++ b/allow-wildcard.json\n@@ -4,1 +4,1 @@\n-...\n+..."
    }
  ]
}
```

`category` is `execution`, `exfiltration` or `secrets`. Findings are sorted by file, line, rule id.
Secrets never appear in full anywhere in the output: the first 4 characters plus `****`.
Patches are proposals; the `-` line of an R05 patch shows the masked text, so it is not directly appliable.

## Examples

```
agent-config-audit scan .                        # project directory, md report
agent-config-audit scan ~/.claude --format json  # user-level settings
agent-config-audit scan testdata/no-deny.json --fail-on medium   # exit 1
agent-config-audit scan .claude/settings.json --patch
```

## Exit codes

0 clean at the threshold, 1 findings at or over it, 2 input error (message on stderr).

## Related repositories

Complements u030-agent-sandbox, which guards commands while they run; this tool reviews the configuration
that decides what is allowed to run. There is no direct overlap.
