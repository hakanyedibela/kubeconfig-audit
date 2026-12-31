package audit

import (
	"os"
	"strings"
	"testing"
)

// TestReadmeListsEveryRule keeps the README's rule table in sync with Rules.
func TestReadmeListsEveryRule(t *testing.T) {
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range Rules {
		row := "| " + r.ID + " | " + r.Severity.String()
		if !strings.Contains(string(readme), row) {
			t.Errorf("README rule table lacks %q (ID and severity must match rules.go)", row)
		}
	}
}
