// Package report renders audit findings as a table, JSON or SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/hakanyedibela/kubeconfig-audit/internal/audit"
)

// Table writes a human-readable report grouped by file.
func Table(w io.Writer, findings []audit.Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "No findings.")
		return err
	}

	var files []string
	byFile := map[string][]audit.Finding{}
	for _, f := range findings {
		if _, seen := byFile[f.File]; !seen {
			files = append(files, f.File)
		}
		byFile[f.File] = append(byFile[f.File], f)
	}

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for i, file := range files {
		if i > 0 {
			fmt.Fprintln(tw)
		}
		fmt.Fprintln(tw, clean(file))
		for _, f := range byFile[file] {
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n",
				strings.ToUpper(f.Severity.String()), f.RuleID, clean(f.Entry), clean(f.Message))
		}
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := fmt.Fprintf(w, "\n%s\n", summaryLine(findings))
	return err
}

// clean drops control characters. Entry names come from the kubeconfig and a
// hostile file could otherwise inject terminal escape sequences.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

func countBySeverity(findings []audit.Finding) map[audit.Severity]int {
	counts := map[audit.Severity]int{}
	for _, f := range findings {
		counts[f.Severity]++
	}
	return counts
}

func summaryLine(findings []audit.Finding) string {
	counts := countBySeverity(findings)
	var parts []string
	for s := audit.Critical; s >= audit.Info; s-- {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	noun := "findings"
	if len(findings) == 1 {
		noun = "finding"
	}
	return fmt.Sprintf("%d %s: %s", len(findings), noun, strings.Join(parts, ", "))
}

// JSON writes {"findings": [...], "summary": {"critical": n, ...}}.
func JSON(w io.Writer, findings []audit.Finding) error {
	if findings == nil {
		findings = []audit.Finding{}
	}
	summary := map[string]int{}
	counts := countBySeverity(findings)
	for s := audit.Info; s <= audit.Critical; s++ {
		summary[s.String()] = counts[s]
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Findings []audit.Finding `json:"findings"`
		Summary  map[string]int  `json:"summary"`
	}{findings, summary})
}

const (
	sarifSchema = "https://json.schemastore.org/sarif-2.1.0.json"
	toolName    = "kubeconfig-audit"
	toolURI     = "https://github.com/hakanyedibela/kubeconfig-audit"
)

// sarifLevel maps severities to SARIF result levels.
func sarifLevel(s audit.Severity) string {
	switch {
	case s >= audit.High:
		return "error"
	case s == audit.Medium:
		return "warning"
	default:
		return "note"
	}
}

// securitySeverity is the CVSS-like score GitHub code scanning uses to rank
// alerts (rules[].properties["security-severity"]).
func securitySeverity(s audit.Severity) string {
	return map[audit.Severity]string{
		audit.Critical: "9.5", audit.High: "8.0", audit.Medium: "5.5", audit.Low: "3.0", audit.Info: "1.0",
	}[s]
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	ShortDescription     sarifMessage      `json:"shortDescription"`
	Help                 sarifMessage      `json:"help"`
	DefaultConfiguration map[string]string `json:"defaultConfiguration"`
	Properties           map[string]string `json:"properties"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
	} `json:"physicalLocation"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

// SARIF writes a SARIF 2.1.0 log, suitable for GitHub code scanning.
func SARIF(w io.Writer, findings []audit.Finding, version string) error {
	rules := make([]sarifRule, 0, len(audit.Rules))
	for _, r := range audit.Rules {
		rules = append(rules, sarifRule{
			ID:                   r.ID,
			Name:                 r.ID,
			ShortDescription:     sarifMessage{r.Title},
			Help:                 sarifMessage{r.Remediation},
			DefaultConfiguration: map[string]string{"level": sarifLevel(r.Severity)},
			Properties:           map[string]string{"security-severity": securitySeverity(r.Severity)},
		})
	}

	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation.URI = filepath.ToSlash(f.File)
		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			Level:     sarifLevel(f.Severity),
			Message:   sarifMessage{f.Entry + ": " + f.Message},
			Locations: []sarifLocation{loc},
		})
	}

	doc := map[string]any{
		"$schema": sarifSchema,
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": toolName, "version": version, "informationUri": toolURI, "rules": rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
