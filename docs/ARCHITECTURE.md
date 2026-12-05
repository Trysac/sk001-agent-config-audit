# Architecture

## Overview

`agent-config-audit` (`sk001`) is a zero-dependency Go command-line tool. Static audit of coding-agent permission configs (Claude Code, Codex, Cursor). It finds broad `allow` rules, missing `deny` rules and secrets in approved commands, and proposes a minimal patch. Deterministic, offline, stdlib-only Go. It never runs or modifies the files it reads.

## Components

| Path | Role |
|---|---|
| `cmd/agent-config-audit/` | Thin `main` package for the `agent-config-audit` binary: passes `os.Args` to the CLI and exits with its code. |
| `internal/audit/` | Package audit statically audits agent configuration files (Claude Code, |
| `e2e/` | End-to-end tests that drive the CLI over `testdata/` fixtures. |
| `testdata/` | Fixtures for unit and end-to-end tests. |
| `skill/` | Agent skill (`SKILL.md` and helper scripts) that wraps the CLI. |

Rules are identified as `SK001-Rnn`; [rules.md](rules.md) lists them and [usage.md](usage.md) shows
the commands, flags and exit codes.
