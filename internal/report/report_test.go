package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hakanyedibela/kubeconfig-audit/internal/audit"
)

var sample = []audit.Finding{
	{RuleID: "KCA001", Severity: audit.Critical, File: "/home/a/.kube/config", Entry: "user admin", Message: "in system:masters"},
	{RuleID: "KCA012", Severity: audit.Info, File: "/home/a/.kube/config", Entry: "user eks", Message: "runs \"aws\""},
}

func TestTableShowsFindingsAndSummary(t *testing.T) {
	var buf bytes.Buffer
	if err := Table(&buf, sample); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"CRITICAL", "KCA001", "user admin", "in system:masters", "INFO", "2 findings: 1 critical, 1 info"} {
		if !strings.Contains(out, want) {
			t.Errorf("table missing %q:\n%s", want, out)
		}
	}
}

func TestTableNoFindings(t *testing.T) {
	var buf bytes.Buffer
	if err := Table(&buf, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "No findings") {
		t.Fatalf("got %q", buf.String())
	}
}

func TestTableStripsTerminalControlCharacters(t *testing.T) {
	evil := []audit.Finding{{RuleID: "KCA014", Severity: audit.Medium, File: "f",
		Entry: "context \x1b]0;pwned\x07evil\x1b[2J", Message: "m\r\n"}}
	var buf bytes.Buffer
	if err := Table(&buf, evil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"\x1b", "\x07", "\r"} {
		if strings.Contains(buf.String(), bad) {
			t.Fatalf("table output contains control character %q: %q", bad, buf.String())
		}
	}
}

func TestJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, sample); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Findings []struct {
			Rule, Severity, File, Entry, Message string
		}
		Summary map[string]int
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid JSON: %v\n%s", err, buf.String())
	}
	if len(doc.Findings) != 2 || doc.Findings[0].Severity != "critical" || doc.Findings[0].Rule != "KCA001" {
		t.Fatalf("unexpected findings: %+v", doc.Findings)
	}
	if doc.Summary["critical"] != 1 || doc.Summary["info"] != 1 || doc.Summary["high"] != 0 {
		t.Fatalf("unexpected summary: %v", doc.Summary)
	}
}

func TestJSONEmptyFindingsIsArray(t *testing.T) {
	var buf bytes.Buffer
	if err := JSON(&buf, nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `"findings": []`) {
		t.Fatalf("want empty array, got %s", buf.String())
	}
}

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	if err := SARIF(&buf, sample, "1.2.3"); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					Rules   []struct {
						ID         string            `json:"id"`
						Properties map[string]string `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string                `json:"ruleId"`
				Level     string                `json:"level"`
				Message   struct{ Text string } `json:"message"`
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI string } `json:"artifactLocation"`
					} `json:"physicalLocation"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("bad header: %+v", doc)
	}
	d := doc.Runs[0].Tool.Driver
	if d.Name != "kubeconfig-audit" || d.Version != "1.2.3" || len(d.Rules) != len(audit.Rules) {
		t.Fatalf("bad driver: name=%s version=%s rules=%d", d.Name, d.Version, len(d.Rules))
	}
	if d.Rules[0].Properties["security-severity"] == "" {
		t.Fatalf("rule lacks security-severity: %+v", d.Rules[0])
	}
	r := doc.Runs[0].Results
	if len(r) != 2 || r[0].RuleID != "KCA001" || r[0].Level != "error" || r[1].Level != "note" {
		t.Fatalf("bad results: %+v", r)
	}
	if !strings.Contains(r[0].Message.Text, "user admin") {
		t.Fatalf("message should name the entry: %q", r[0].Message.Text)
	}
	if r[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "/home/a/.kube/config" {
		t.Fatalf("bad location: %+v", r[0].Locations)
	}
}
