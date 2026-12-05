# Project record

## Objective

Static audit of coding-agent permission configs (Claude Code, Codex, Cursor). It finds broad `allow` rules, missing `deny` rules and secrets in approved commands, and proposes a minimal patch. Deterministic, offline, stdlib-only Go. It never runs or modifies the files it reads.

## Scope

- In scope: the commands documented in [README.md](../README.md) and [usage.md](usage.md), tested.
- Out of scope: anything that needs dependencies, network or code execution without an accepted ADR.

## Timeline

| Date | Event |
|---|---|
| 2026 | Repository created as a skill utility. |
| 2026-12-05 | Standard gate program and central CI added (ADR 0002). |

## Effort metrics

Measured values only; a value that has not been measured stays "pending measurement".

| Metric | Value |
|---|---|
| Tokens (input / output) | pending measurement |
| Hours (human) | pending measurement |
| Cost (USD) | pending measurement |
