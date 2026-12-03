#!/bin/sh
# Local validation: build, unit + e2e tests, lite skill scripts, determinism.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
bin="$tmp/agent-config-audit"

echo "== build and vet"
go build -o "$bin" ./cmd/agent-config-audit
go vet ./...

echo "== unit and e2e tests"
go test ./... -count=1

echo "== lite skill scripts"
skill=skill/agent-config-audit/scripts
for f in $skill/*.sh; do sh -n "$f"; done
check_rule() { # file rule
  out=$(sh $skill/audit.sh "$1" || true)
  echo "$out" | grep -q "$2" || { echo "lite script: $2 not reported for $1" >&2; exit 1; }
}
check_rule testdata/allow-wildcard.json SK001-R01
check_rule testdata/allow-interp.json SK001-R02
check_rule testdata/allow-net.json SK001-R03
check_rule testdata/no-deny.json SK001-R04
check_rule testdata/token-in-cmd.json SK001-R05
if ! sh $skill/audit.sh testdata/clean.json >/dev/null; then echo "lite script flagged clean.json" >&2; exit 1; fi
if sh $skill/audit.sh testdata/token-in-cmd.json | grep -q "EXAMPLE0000"; then echo "lite script leaked a secret" >&2; exit 1; fi

echo "== determinism"
for f in testdata/allow-net.json testdata/token-in-cmd.json testdata/project; do
  "$bin" scan "$f" --format json > "$tmp/a.json" || true
  "$bin" scan "$f" --format json > "$tmp/b.json" || true
  cmp -s "$tmp/a.json" "$tmp/b.json" || { echo "non-deterministic output for $f" >&2; exit 1; }
done
sh $skill/audit.sh testdata/allow-net.json > "$tmp/a.txt" || true
sh $skill/audit.sh testdata/allow-net.json > "$tmp/b.txt" || true
cmp -s "$tmp/a.txt" "$tmp/b.txt" || { echo "lite script non-deterministic" >&2; exit 1; }

echo "== exit codes"
set +e
"$bin" scan testdata/clean.json >/dev/null; [ $? -eq 0 ] || { echo "expected exit 0" >&2; exit 1; }
"$bin" scan testdata/allow-wildcard.json >/dev/null; [ $? -eq 1 ] || { echo "expected exit 1" >&2; exit 1; }
"$bin" scan testdata/invalid.json >/dev/null 2>&1; [ $? -eq 2 ] || { echo "expected exit 2" >&2; exit 1; }
set -e
echo "check.sh: OK"
