package audit

import (
	"fmt"
	"strings"
)

// makePatch renders a suggested diff hunk. It is a proposal for a human to
// review; the tool never writes to the analyzed files.
func makePatch(file string, line int, removed, added []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s\n+++ b/%s\n", file, file)
	fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@\n", line, len(removed), line, len(added))
	for _, r := range removed {
		b.WriteString("-" + r + "\n")
	}
	for _, a := range added {
		b.WriteString("+" + a + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// indentOf returns the leading whitespace of a line.
func indentOf(line string) string {
	return line[:len(line)-len(strings.TrimLeft(line, " \t"))]
}
