package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testNow = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// insecureConfig triggers KCA006 (high) and KCA010 (medium).
const insecureConfig = `clusters:
- name: k
  cluster:
    server: https://x
    insecure-skip-tls-verify: true
users:
- name: u
  user:
    token: opaque-secret-token
contexts:
- name: c
  context: {cluster: k, user: u}
current-context: c
`

const cleanConfig = `clusters:
- name: k
  cluster: {server: "https://x"}
users:
- name: u
  user:
    exec: {command: kubelogin}
contexts:
- name: c
  context: {cluster: k, user: u}
current-context: c
`

func write(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func runCLI(env map[string]string, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	getenv := func(k string) string { return env[k] }
	code = run(args, getenv, &out, &errOut, testNow)
	return code, out.String(), errOut.String()
}

func TestExitCodes(t *testing.T) {
	insecure, clean := write(t, insecureConfig), write(t, cleanConfig)
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"high finding fails at default threshold", []string{insecure}, 1},
		{"clean config passes", []string{clean}, 0},
		{"threshold above findings passes", []string{"--fail-on", "critical", insecure}, 0},
		{"info finding fails at info threshold", []string{"--fail-on", "info", clean}, 1},
		{"none never fails", []string{"--fail-on", "none", insecure}, 0},
		{"missing explicit file is an error", []string{"/does/not/exist"}, 2},
		{"unknown flag is an error", []string{"--bogus"}, 2},
		{"bad severity is an error", []string{"--fail-on", "nope", clean}, 2},
		{"bad format is an error", []string{"--format", "xml", clean}, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _, stderr := runCLI(nil, tt.args...)
			if code != tt.want {
				t.Fatalf("exit = %d, want %d (stderr: %s)", code, tt.want, stderr)
			}
		})
	}
}

func TestDefaultPathsSkipMissingFiles(t *testing.T) {
	insecure := write(t, insecureConfig)
	env := map[string]string{"KUBECONFIG": "/missing/one" + string(os.PathListSeparator) + insecure}

	code, out, _ := runCLI(env)
	if code != 1 || !strings.Contains(out, "KCA006") {
		t.Fatalf("exit=%d out=%s", code, out)
	}
}

func TestNoKubeconfigFound(t *testing.T) {
	code, _, stderr := runCLI(map[string]string{"HOME": t.TempDir()})
	if code != 2 || !strings.Contains(stderr, "no kubeconfig found") {
		t.Fatalf("exit=%d stderr=%s", code, stderr)
	}
}

func TestJSONOutputAndNoSecretLeak(t *testing.T) {
	code, out, _ := runCLI(nil, "--format", "json", write(t, insecureConfig))
	if code != 1 {
		t.Fatalf("exit = %d", code)
	}
	var doc map[string]any
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if strings.Contains(out, "opaque-secret-token") {
		t.Fatal("output leaks the token")
	}
}

func TestSARIFOutput(t *testing.T) {
	_, out, _ := runCLI(nil, "--format", "sarif", write(t, insecureConfig))
	if !strings.Contains(out, `"version": "2.1.0"`) || !strings.Contains(out, `"ruleId": "KCA006"`) {
		t.Fatalf("unexpected SARIF: %s", out)
	}
}

func TestVersion(t *testing.T) {
	code, out, _ := runCLI(nil, "--version")
	if code != 0 || !strings.Contains(out, "kubeconfig-audit") {
		t.Fatalf("exit=%d out=%q", code, out)
	}
}

func TestWarnDays(t *testing.T) {
	_, _, stderr := runCLI(nil, "--warn-days", "-1", write(t, cleanConfig))
	if !strings.Contains(stderr, "warn-days") {
		t.Fatalf("negative warn-days should be rejected, stderr=%q", stderr)
	}
}

func TestUnreadableFileDoesNotPrintCleanResult(t *testing.T) {
	code, out, stderr := runCLI(nil, "/does/not/exist")
	if code != 2 || strings.Contains(out, "No findings") || !strings.Contains(stderr, "/does/not/exist") {
		t.Fatalf("exit=%d out=%q stderr=%q", code, out, stderr)
	}
}

func TestDoubleDashTreatsFlagLikeNamesAsFiles(t *testing.T) {
	// The GitHub Action passes "--" before user-supplied file names, so a file
	// called "--version" or "--fail-on=none" cannot change behaviour.
	code, out, _ := runCLI(nil, "--", "--version")
	if code != 2 || strings.Contains(out, "kubeconfig-audit dev") {
		t.Fatalf("exit=%d out=%q", code, out)
	}
	code, _, _ = runCLI(nil, "--fail-on", "high", "--", write(t, insecureConfig), "--fail-on=none")
	if code != 2 { // the flag-like name is a missing file -> fail closed
		t.Fatalf("exit=%d, want 2", code)
	}
}
