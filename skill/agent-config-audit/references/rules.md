# Rules reference (lite)

## SK001-R01 unscoped allow (high)
`"Bash"`, `"Bash(*)"` or `"*"` in `permissions.allow` lets every shell command run without approval.
Fix: list the exact commands, for example `Bash(git status:*)`, `Bash(npm test:*)`.

## SK001-R02 arbitrary interpreter (high)
`Bash(python -c:*)`, `Bash(bash:*)`, `Bash(sh -c:*)`, `Bash(node -e:*)`, `Bash(eval:*)` accept any code as argument, so they bypass every other rule.
Fix: allow a specific script, such as `Bash(python scripts/check.py)`.
Not flagged: `Bash(python -m pytest:*)` (a fixed module) and any interpreter with a script path.

## SK001-R03 network without domain (high, medium for WebFetch)
`Bash(curl:*)`, `Bash(wget:*)`, `Bash(nc:*)` and a bare `WebFetch` can send files or tokens to any host.
Fix: pin the host, for example `Bash(curl https://api.example.com/:*)` or `WebFetch(domain:example.com)`.

## SK001-R04 missing deny rules (medium)
No deny entry mentions `.env`, `.ssh`, `.aws` or `.pem`, so the agent may read credentials.
Fix: add to `permissions.deny`: `Read(./.env*)`, `Read(~/.ssh/**)`, `Read(~/.aws/**)`, `Read(**/*.pem)`.

## SK001-R05 secret in an approved command (critical)
A token or key appears in a rule or value (GitHub tokens, AWS access keys, `sk-` keys, Slack tokens, bearer headers, `password=` style values, private key headers).
The output shows only the first four characters followed by `****`.
Fix: revoke and rotate first (see `rotation-plan.md`), then remove the value and read it from the tool's own secret storage.
