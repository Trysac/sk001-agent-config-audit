package audit

import "testing"

func TestInputErrorMessage(t *testing.T) {
	if got := inputErr("bad input").Error(); got != "bad input" {
		t.Fatalf("Error() = %q", got)
	}
}
