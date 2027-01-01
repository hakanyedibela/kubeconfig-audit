// Command kubeconfig-audit checks kubeconfig files for security problems,
// fully offline: it never contacts a cluster and never runs exec plugins.
//
// Installed as kubectl-audit_kubeconfig it also works as "kubectl audit-kubeconfig".
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"time"

	"github.com/hakanyedibela/kubeconfig-audit/internal/audit"
	"github.com/hakanyedibela/kubeconfig-audit/internal/kubeconfig"
	"github.com/hakanyedibela/kubeconfig-audit/internal/report"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Getenv, os.Stdout, os.Stderr, time.Now()))
}

func run(args []string, getenv func(string) string, stdout, stderr io.Writer, now time.Time) int {
	fl := flag.NewFlagSet("kubeconfig-audit", flag.ContinueOnError)
	fl.SetOutput(stderr)
	format := fl.String("format", "table", "output format: table, json or sarif")
	failOn := fl.String("fail-on", "high", "exit 1 if a finding is at least this severe: info, low, medium, high, critical or none")
	warnDays := fl.Int("warn-days", 30, "warn about certificates expiring within this many days")
	showVersion := fl.Bool("version", false, "print version and exit")
	fl.Usage = func() {
		fmt.Fprintf(stderr, "Usage: kubeconfig-audit [flags] [kubeconfig ...]\n\n"+
			"Audits kubeconfig files offline. Without arguments it reads $KUBECONFIG or ~/.kube/config.\n\n")
		fl.PrintDefaults()
	}
	if err := fl.Parse(args); err != nil {
		return exitError
	}

	if *showVersion {
		fmt.Fprintf(stdout, "kubeconfig-audit %s\n", version)
		return exitOK
	}

	threshold, err := parseThreshold(*failOn)
	if err != nil {
		fmt.Fprintf(stderr, "error: --fail-on: %v\n", err)
		return exitError
	}
	if *warnDays < 0 {
		fmt.Fprintln(stderr, "error: --warn-days must not be negative")
		return exitError
	}
	render, err := renderer(*format)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return exitError
	}

	cfgs, loadFailed := loadConfigs(fl.Args(), getenv, stderr)
	if len(cfgs) == 0 {
		if !loadFailed {
			fmt.Fprintln(stderr, "error: no kubeconfig found (pass a file or set KUBECONFIG)")
		}
		// Nothing was audited: print no report rather than an empty "clean" one.
		return exitError
	}

	findings := audit.Run(cfgs, audit.Options{Now: now, WarnDays: *warnDays})
	if err := render(stdout, findings); err != nil {
		fmt.Fprintf(stderr, "error: writing report: %v\n", err)
		return exitError
	}

	// Fail closed: a file we could not audit must not look like a clean result.
	if loadFailed {
		return exitError
	}
	if threshold != nil {
		for _, f := range findings {
			if f.Severity >= *threshold {
				return exitFindings
			}
		}
	}
	return exitOK
}

// parseThreshold returns nil for "none" (never fail on findings).
func parseThreshold(name string) (*audit.Severity, error) {
	if name == "none" {
		return nil, nil
	}
	s, err := audit.ParseSeverity(name)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func renderer(format string) (func(io.Writer, []audit.Finding) error, error) {
	switch format {
	case "table":
		return report.Table, nil
	case "json":
		return report.JSON, nil
	case "sarif":
		return func(w io.Writer, f []audit.Finding) error { return report.SARIF(w, f, version) }, nil
	default:
		return nil, fmt.Errorf("unknown --format %q (want table, json or sarif)", format)
	}
}

// loadConfigs loads explicit files (all must load) or the default locations
// (missing files are skipped, as kubectl does).
func loadConfigs(explicit []string, getenv func(string) string, stderr io.Writer) ([]*kubeconfig.Config, bool) {
	paths, skipMissing := explicit, false
	if len(paths) == 0 {
		paths, skipMissing = kubeconfig.DefaultPaths(getenv("KUBECONFIG"), kubeconfig.HomeDir(runtime.GOOS, getenv, os.Stat)), true
	}

	var cfgs []*kubeconfig.Config
	failed := false
	for _, p := range paths {
		cfg, err := kubeconfig.Load(p)
		switch {
		case err == nil:
			cfgs = append(cfgs, cfg)
		case skipMissing && errors.Is(err, fs.ErrNotExist):
			continue
		default:
			fmt.Fprintf(stderr, "error: %v\n", err)
			failed = true
		}
	}
	return cfgs, failed
}
