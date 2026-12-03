# Rules

Every rule has at least one positive and one negative fixture in `testdata/`.

## SK001-R01 unscoped allow
Severity high, risk execution. Fixtures: `allow-wildcard.json`, `allow-bare-bash.json` (positive), `clean.json` (negative).
Detects `Bash`, `Bash(*)`, `Bash(**)`, `Bash(:*)` or `*` in `permissions.allow`.
Why: every shell command runs with no approval, so one injected instruction is enough for code execution.
Positive: `"Bash(*)"`. Negative: `"Bash(git status:*)"`.
Fix: list the exact commands needed.

## SK001-R02 arbitrary interpreter
Severity high, risk execution. Fixtures: `allow-interp.json` (positive), `allow-interp-neg.json` (negative).
Detects an interpreter (`bash`, `sh`, `python`, `node`, `perl`, `eval`, `xargs`, `env`, `sudo`, ...) allowed with no
script, or with `-c`/`-e` style inline code.
Why: it turns the allow list into an arbitrary code runner.
Positive: `"Bash(python -c:*)"`. Negative: `"Bash(python scripts/check.py)"`, `"Bash(python -m pytest:*)"`.
Fix: allow a named script.

## SK001-R03 network without domain
Severity high (medium for `WebFetch`), risk exfiltration. Fixtures: `allow-net.json` (positive), `allow-net-neg.json` (negative).
Detects `curl`, `wget`, `nc`, `ncat`, `telnet`, `ssh`, `scp`, `ftp`, `socat` allowed without a host or URL, and a bare `WebFetch`.
Why: allowed network access with unrestricted destination is a ready exfiltration channel.
Positive: `"Bash(curl:*)"`. Negative: `"Bash(curl https://api.example.com/:*)"`, `"WebFetch(domain:example.com)"`.
Fix: pin the domain.

## SK001-R04 missing deny rules
Severity medium, risk secrets. Fixtures: `no-deny.json`, `partial-deny.json` (positive), `clean.json` (negative).
Detects absence of deny entries that mention `.env`, `.ssh`, `.aws` and `.pem` across all Claude settings files in scope.
Why: without them the agent can read credentials.
Fix: add `Read(./.env*)`, `Read(~/.ssh/**)`, `Read(~/.aws/**)`, `Read(**/*.pem)` to `permissions.deny`.

## SK001-R05 secret in approved command
Severity critical, risk secrets. Fixtures: `token-in-cmd.json` (positive), `clean.json` (negative).
Detects GitHub tokens (`ghp_`, `github_pat_`), AWS access key ids, `sk-` keys, Slack tokens, Google API keys,
private key headers, bearer tokens, credentials in URLs and `token=`/`password=` style values, on any line of any scanned file.
The value is masked to 4 characters plus `****`. Fix: revoke, rotate, remove, then read from a protected store.

## SK001-R06 local settings tracked in git
Severity medium, risk secrets. Fixture: built at test time (`TestLocalTracked`) because a nested `.git` cannot be committed.
Detects `.claude/settings.local.json` listed in `<root>/.git/index`. Negative: same file with no index entry.
Fix: `git rm --cached` and add it to `.gitignore`.

## SK001-R07 bypass mode by default
Severity high, risk execution. Fixtures: `bypass.json`, `codex-sandbox.toml` (positive), `clean.json`, `codex-safe.toml` (negative).
Detects `defaultMode: bypassPermissions` or `skipDangerousModePermissionPrompt: true` (Claude Code) and
`sandbox_mode = "danger-full-access"` (Codex).

## SK001-R08 auto-execution without a command list
Severity high, risk execution. Fixtures: `codex-auto.toml`, `cursor-mcp/`, `cursor-rules/` (positive),
`codex-safe.toml`, `cursor-safe/` (negative).
Detects Codex `approval_policy = "never"`, Cursor MCP servers with `autoApprove`/`alwaysAllow` set to `true` or `["*"]`,
and Cursor rules telling the agent to run commands without asking.
