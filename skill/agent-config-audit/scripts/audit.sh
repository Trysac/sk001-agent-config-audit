#!/bin/sh
# Lite audit of one Claude Code settings file (rules R01-R05).
# Usage: sh audit.sh <settings-file>
# Output: one finding per line, tab separated: id, severity, line, evidence.
# Exit: 0 no findings, 1 findings, 2 input error. Secrets are masked (first 4 chars + ****).
set -eu
if [ $# -ne 1 ]; then
  echo "usage: sh audit.sh <settings-file>" >&2
  exit 2
fi
file=$1
if [ ! -f "$file" ]; then
  echo "error: cannot read $file" >&2
  exit 2
fi
LC_ALL=C awk '
function mask(s) { return substr(s, 1, 4) "****" }
function report(id, sev, ln, ev) { printf "%s\t%s\t%d\t%s\n", id, sev, ln, ev; found = 1 }
function masked_line(line,   t, tok, i, k, pat, minlen, hit, out) {
  out = line; hit = 0
  for (k = 1; k <= npat; k++) {
    pat = pats[k]; minlen = mins[k]; t = out
    while (match(t, pat)) {
      tok = substr(t, RSTART, RLENGTH)
      t = substr(t, RSTART + RLENGTH)
      if (length(tok) >= minlen) {
        i = index(out, tok)
        if (i > 0) { out = substr(out, 1, i - 1) mask(tok) substr(out, i + length(tok)); hit = 1 }
      }
    }
  }
  return hit ? out : ""
}
function classify(s, ln,   tool, spec, hasspec, p, w, cmd, first, rest) {
  tool = s; spec = ""; hasspec = 0
  p = index(s, "(")
  if (p > 0) { tool = substr(s, 1, p - 1); spec = substr(s, p + 1); sub(/\)$/, "", spec); hasspec = 1 }
  gsub(/^[ ]+|[ ]+$/, "", spec)
  if (tool == "*" || (tool == "Bash" && (!hasspec || spec ~ /^(\*|\*\*|:\*|\*:\*)?$/))) {
    report("SK001-R01", "high", ln, s); return
  }
  if (tool == "WebFetch" && (!hasspec || spec ~ /^(\*|\*\*)?$/)) {
    report("SK001-R03", "medium", ln, s); return
  }
  if (tool != "Bash") return
  sub(/:\*$/, "", spec); sub(/ \*$/, "", spec)
  split(spec, w, " ")
  cmd = w[1]; sub(/^.*[\/\\]/, "", cmd); cmd = tolower(cmd); first = w[2]
  if (index(interp, " " cmd " ") > 0 && (first == "" || first == "-c" || first == "-e" || first == "-ec" || first == "-lc" || tolower(first) == "-command" || tolower(first) == "/c")) {
    report("SK001-R02", "high", ln, s); return
  }
  if (index(netcmd, " " cmd " ") > 0) {
    rest = spec; sub(/^[^ ]+/, "", rest)
    if (rest !~ /:\/\// && rest !~ /[A-Za-z0-9-]+\.[A-Za-z][A-Za-z]+/) report("SK001-R03", "high", ln, s)
  }
}
BEGIN {
  interp = " bash sh zsh dash ksh fish python python2 python3 node deno bun perl ruby php lua powershell pwsh cmd eval exec xargs env sudo "
  netcmd = " curl wget nc ncat netcat telnet ssh scp ftp socat "
  n = 0
  pats[++n] = "gh[pousr]_[A-Za-z0-9]+"; mins[n] = 20
  pats[++n] = "github_pat_[A-Za-z0-9_]+"; mins[n] = 30
  pats[++n] = "AKIA[0-9A-Z]+"; mins[n] = 20
  pats[++n] = "sk-[A-Za-z0-9_-]+"; mins[n] = 23
  pats[++n] = "xox[baprs]-[A-Za-z0-9-]+"; mins[n] = 15
  pats[++n] = "AIza[0-9A-Za-z_-]+"; mins[n] = 34
  npat = n
  sect = ""; found = 0; permline = 1; opened = 0; closed = 0
}
{
  line = $0
  if (permline == 1 && line ~ /"permissions"/) permline = NR
  tmp = line; gsub(/"([^"\\]|\\.)*"/, "", tmp)
  nopen = gsub(/\{/, "", tmp); nclose = gsub(/\}/, "", tmp)
  opened += nopen; closed += nclose
  m = masked_line(line)
  if (m != "") { gsub(/^[ \t]+/, "", m); report("SK001-R05", "critical", NR, m) }
  rest = line
  if (line ~ /"allow"[ \t]*:/) { sect = "allow"; rest = substr(line, index(line, "[") + 1) }
  else if (line ~ /"deny"[ \t]*:/) { sect = "deny"; rest = substr(line, index(line, "[") + 1) }
  else if (line ~ /"ask"[ \t]*:/) { sect = "ask"; rest = substr(line, index(line, "[") + 1) }
  if (sect != "") {
    scan = rest
    while (match(scan, /"([^"\\]|\\.)*"/)) {
      entry = substr(scan, RSTART + 1, RLENGTH - 2)
      scan = substr(scan, RSTART + RLENGTH)
      if (sect == "allow") classify(entry, NR)
      else if (sect == "deny") denytext = denytext "\n" entry
    }
    tmp2 = rest; gsub(/"([^"\\]|\\.)*"/, "", tmp2)
    if (tmp2 ~ /\]/) sect = ""
  }
}
END {
  if (opened != closed) { print "error: unbalanced braces, not valid JSON" > "/dev/stderr"; exit 2 }
  miss = ""
  if (index(denytext, ".env") == 0) miss = miss " .env"
  if (index(denytext, ".ssh") == 0) miss = miss " .ssh"
  if (index(denytext, ".aws") == 0) miss = miss " .aws"
  if (index(denytext, ".pem") == 0) miss = miss " *.pem"
  if (miss != "") report("SK001-R04", "medium", permline, "no deny rule for:" miss)
  exit(found ? 1 : 0)
}' "$file"
