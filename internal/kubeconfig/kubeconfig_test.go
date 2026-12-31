package kubeconfig

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const sampleYAML = `apiVersion: v1
kind: Config
current-context: admin@lab
clusters:
- name: lab
  cluster:
    server: https://10.0.0.1:6443
    insecure-skip-tls-verify: true
users:
- name: admin
  user:
    token: abc.def.ghi
    exec:
      command: aws
      args: ["eks", "get-token"]
      env:
      - name: AWS_PROFILE
        value: prod
    auth-provider:
      name: oidc
contexts:
- name: admin@lab
  context:
    cluster: lab
    user: admin
`

func TestLoadParsesYAML(t *testing.T) {
	p := writeFile(t, t.TempDir(), "config", sampleYAML)

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Path != p || cfg.CurrentContext != "admin@lab" {
		t.Fatalf("unexpected header: %+v", cfg)
	}
	if len(cfg.Clusters) != 1 || !cfg.Clusters[0].Cluster.InsecureSkipTLSVerify {
		t.Fatalf("cluster not parsed: %+v", cfg.Clusters)
	}
	u := cfg.Users[0].User
	if u.Token != "abc.def.ghi" || u.Exec == nil || u.Exec.Command != "aws" || len(u.Exec.Env) != 1 {
		t.Fatalf("user not parsed: %+v", u)
	}
	if u.AuthProvider == nil || u.AuthProvider.Name != "oidc" {
		t.Fatalf("auth-provider not parsed: %+v", u.AuthProvider)
	}
	if cfg.Contexts[0].Context.User != "admin" {
		t.Fatalf("context not parsed: %+v", cfg.Contexts)
	}
	if cfg.Mode.Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", cfg.Mode.Perm())
	}
}

func TestLoadParsesJSON(t *testing.T) {
	p := writeFile(t, t.TempDir(), "config.json",
		`{"current-context":"c","contexts":[{"name":"c","context":{"cluster":"k","user":"u"}}]}`)

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.CurrentContext != "c" || cfg.Contexts[0].Context.Cluster != "k" {
		t.Fatalf("unexpected: %+v", cfg)
	}
}

func TestLoadRejectsOversizedFile(t *testing.T) {
	p := writeFile(t, t.TempDir(), "big", strings.Repeat("#", MaxFileSize+1))

	_, err := Load(p)
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("err = %v, want ErrTooLarge", err)
	}
}

func TestLoadRejectsNonRegularFile(t *testing.T) {
	_, err := Load(t.TempDir())
	if err == nil {
		t.Fatal("expected error for directory")
	}
}

func TestLoadErrorNeverContainsFileContent(t *testing.T) {
	secret := "s3cr3t-token-value"
	// A type mismatch makes the YAML library quote the offending value.
	p := writeFile(t, t.TempDir(), "bad", "users:\n- name: x\n  user:\n    exec: "+secret+"\n")

	_, err := Load(p)
	if err == nil {
		t.Fatal("expected parse error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaks file content: %v", err)
	}
	if !strings.Contains(err.Error(), "line 4") {
		t.Fatalf("error should keep the line number: %v", err)
	}
}

func TestLoadReadsReferencedCertificateFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "client.crt", "CERTDATA")
	writeFile(t, dir, "ca.crt", "CADATA")
	p := writeFile(t, dir, "config", `clusters:
- name: k
  cluster:
    server: https://x
    certificate-authority: ca.crt
users:
- name: u
  user:
    client-certificate: client.crt
`)

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := string(cfg.Users[0].User.ClientCertificatePEM); got != "CERTDATA" {
		t.Fatalf("client cert PEM = %q", got)
	}
	if got := string(cfg.Clusters[0].Cluster.CAPEM); got != "CADATA" {
		t.Fatalf("CA PEM = %q", got)
	}
}

func TestLoadRecordsUnreadableReferencedFile(t *testing.T) {
	p := writeFile(t, t.TempDir(), "config", `users:
- name: u
  user:
    client-certificate: /does/not/exist.crt
`)

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("a missing referenced file must not fail the whole load: %v", err)
	}
	if cfg.Users[0].User.ClientCertificateErr == nil {
		t.Fatal("expected ClientCertificateErr to be set")
	}
}

func TestDefaultPaths(t *testing.T) {
	sep := string(os.PathListSeparator)
	tests := []struct {
		name, env, home string
		want            []string
	}{
		{"unset", "", "/home/a", []string{"/home/a/.kube/config"}},
		{"single", "/x/c1", "/home/a", []string{"/x/c1"}},
		{"list with empties", "/x/c1" + sep + sep + "/x/c2", "/home/a", []string{"/x/c1", "/x/c2"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := DefaultPaths(tt.env, tt.home)
			if strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestRepeatedReferencesAreBounded(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "big.pem", strings.Repeat("A", 1<<20)) // 1 MiB
	var b strings.Builder
	b.WriteString("clusters:\n")
	for i := 0; i < 200; i++ { // 200 MiB if every reference were read in full
		fmt.Fprintf(&b, "- name: c%d\n  cluster:\n    server: https://x\n    certificate-authority: big.pem\n", i)
	}
	p := writeFile(t, dir, "config", b.String())

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	last := cfg.Clusters[len(cfg.Clusters)-1].Cluster
	if !errors.Is(last.CAErr, ErrCertBudget) || last.CAPEM != nil {
		t.Fatalf("expected the certificate budget to be exhausted, got err=%v len=%d", last.CAErr, len(last.CAPEM))
	}
	if first := cfg.Clusters[0].Cluster; first.CAErr != nil || len(first.CAPEM) != 1<<20 {
		t.Fatalf("first reference should load: err=%v", first.CAErr)
	}
}

func TestTooManyEntriesRejected(t *testing.T) {
	var b strings.Builder
	b.WriteString("contexts:\n")
	for i := 0; i <= MaxEntries; i++ {
		fmt.Fprintf(&b, "- name: c%d\n", i)
	}
	p := writeFile(t, t.TempDir(), "config", b.String())

	if _, err := Load(p); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("err = %v, want ErrTooManyEntries", err)
	}
}
