// Package audit runs offline security checks over parsed kubeconfig files.
//
// Invariant: a Finding never contains a secret value (token, password, key,
// certificate data, exec arguments or environment values). Messages describe
// *what* is stored, never the value itself.
package audit

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/hakanyedibela/kubeconfig-audit/internal/kubeconfig"
)

// Finding is one problem found in a kubeconfig.
type Finding struct {
	RuleID   string   `json:"rule"`
	Severity Severity `json:"severity"`
	File     string   `json:"file"`
	// Entry names the affected item, e.g. "user admin" or "cluster prod".
	Entry   string `json:"entry"`
	Message string `json:"message"`
}

// Options control time-dependent checks.
type Options struct {
	// Now is injected so results are reproducible in tests.
	Now time.Time
	// WarnDays is how far ahead KCA003 warns about certificate expiry.
	WarnDays int
}

// Run audits the given files. They are checked together, because with a
// KUBECONFIG list a context in one file may reference a user in another.
// Findings are sorted by descending severity.
func Run(cfgs []*kubeconfig.Config, o Options) []Finding {
	var out []Finding
	for _, cfg := range cfgs {
		out = append(out, checkPermissions(cfg)...)
		for _, c := range cfg.Clusters {
			out = append(out, checkCluster(cfg.Path, c, o)...)
		}
		for _, u := range cfg.Users {
			out = append(out, checkUser(cfg.Path, u, o)...)
		}
	}
	out = append(out, checkReferences(cfgs)...)

	sort.SliceStable(out, func(i, j int) bool { return out[i].Severity > out[j].Severity })
	return out
}

func newFinding(ruleID, file, entry, format string, args ...any) Finding {
	r, ok := RuleByID(ruleID)
	if !ok {
		panic("audit: unknown rule " + ruleID) // programming error, caught by tests
	}
	return Finding{RuleID: ruleID, Severity: r.Severity, File: file, Entry: sanitize(entry), Message: sanitize(fmt.Sprintf(format, args...))}
}

// sanitize drops control characters (terminal escape sequences) and Unicode
// format characters such as U+202E RIGHT-TO-LEFT OVERRIDE, which could make a
// name from a hostile kubeconfig display as something else.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}
