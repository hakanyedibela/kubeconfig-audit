package kubeconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

func TestLoadReadsTokenFileAndProxyURL(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "token", "TOKENDATA\n")
	p := writeFile(t, dir, "config", `clusters:
- name: k
  cluster:
    server: https://x
    proxy-url: socks5://proxy:1080
users:
- name: u
  user:
    tokenFile: token
`)

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	u := cfg.Users[0].User
	if string(u.TokenFileData) != "TOKENDATA\n" || u.TokenFileErr != nil {
		t.Fatalf("token file = %q, %v", u.TokenFileData, u.TokenFileErr)
	}
	if u.TokenFileMode.Perm() != 0o600 {
		t.Fatalf("token file mode = %v", u.TokenFileMode)
	}
	if got := cfg.Clusters[0].Cluster.ProxyURL; got != "socks5://proxy:1080" {
		t.Fatalf("proxy-url = %q", got)
	}
}

// The private key is only stat'ed, never opened: a key the auditor cannot
// read (mode 0000) still yields its permission bits and no error.
func TestClientKeyIsStatNotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read mode-0000 files")
	}
	dir := t.TempDir()
	key := writeFile(t, dir, "client.key", "not read")
	if err := os.Chmod(key, 0o000); err != nil {
		t.Fatal(err)
	}
	p := writeFile(t, dir, "config", "users:\n- name: u\n  user:\n    client-key: client.key\n")

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	u := cfg.Users[0].User
	if u.ClientKeyErr != nil || u.ClientKeyMode.Perm() != 0o000 || !u.ClientKeyMode.IsRegular() {
		t.Fatalf("ClientKeyMode = %v, ClientKeyErr = %v", u.ClientKeyMode, u.ClientKeyErr)
	}
}

func TestClientKeyMissingOrNotRegular(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "keydir"), 0o700); err != nil {
		t.Fatal(err)
	}
	p := writeFile(t, dir, "config", `users:
- name: missing
  user:
    client-key: /does/not/exist.key
- name: dir
  user:
    client-key: keydir
`)

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := cfg.Users[0].User.ClientKeyErr; !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing key: err = %v", err)
	}
	if err := cfg.Users[1].User.ClientKeyErr; !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory as key: err = %v", err)
	}
}

func TestOversizedTokenFileRejected(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "token", strings.Repeat("a", MaxTokenFileSize+1))
	p := writeFile(t, dir, "config", "users:\n- name: u\n  user:\n    tokenFile: token\n")

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	u := cfg.Users[0].User
	if !errors.Is(u.TokenFileErr, ErrTooLarge) || u.TokenFileData != nil {
		t.Fatalf("TokenFileErr = %v, data %d bytes", u.TokenFileErr, len(u.TokenFileData))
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
	if !errors.Is(last.CAErr, ErrReadBudget) || last.CAPEM != nil {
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

// Distinct files that each fail the budget must not pile up in the cache:
// once the budget is spent, no further file is read at all.
func TestDistinctFilesOverBudgetAreNotRead(t *testing.T) {
	dir := t.TempDir()
	const n, size = 10, 9 << 20 // 90 MiB in total, over MaxReferencedBytes
	big := strings.Repeat("a", size)
	r := &resolver{dir: dir, cache: map[string]cachedFile{}}
	for i := range n {
		name := fmt.Sprintf("f%d.pem", i)
		if i < n-1 { // the last file does not exist: "not found" would prove it was looked up
			writeFile(t, dir, name, big)
		}
		_, _ = r.resolve("", name) // over-budget errors are the point of the test
	}
	held := 0
	for _, c := range r.cache {
		held += len(c.data)
	}
	if held > MaxReferencedBytes {
		t.Fatalf("cache holds %d MiB, more than the %d MiB budget", held>>20, MaxReferencedBytes>>20)
	}
	if c := r.cache[filepath.Join(dir, "f9.pem")]; !errors.Is(c.err, ErrReadBudget) {
		t.Fatalf("last file: err %v; want ErrReadBudget without touching the disk", c.err)
	}
}

func TestIsNetworkPath(t *testing.T) {
	tests := []struct {
		goos, path string
		want       bool
	}{
		{"windows", `\\attacker.example\share\ca.pem`, true},
		{"windows", `//attacker.example/share/ca.pem`, true},
		{"windows", `\/attacker.example/share/ca.pem`, true},
		{"windows", `\\?\UNC\attacker.example\share\ca.pem`, true},
		{"windows", `\\?\C:\certs\ca.pem`, true}, // refused too: the prefix can't be told apart cheaply
		{"windows", `\\.\pipe\creds`, true},
		{"windows", `\??\UNC\attacker.example\share\ca.pem`, true},
		{"windows", `C:\certs\ca.pem`, false},
		{"windows", `certs\ca.pem`, false},
		{"windows", `\certs\ca.pem`, false},
		{"linux", `//attacker.example/share/ca.pem`, false},
		{"darwin", `\\attacker.example\share\ca.pem`, false},
	}
	for _, tt := range tests {
		if got := isNetworkPath(tt.goos, tt.path); got != tt.want {
			t.Errorf("isNetworkPath(%q, %q) = %v, want %v", tt.goos, tt.path, got, tt.want)
		}
	}
}

// fakeFS answers stat calls for HomeDir from a fixed set of paths.
type fakeFS map[string]fs.FileMode

func (f fakeFS) stat(p string) (fs.FileInfo, error) {
	m, ok := f[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return fakeInfo{m}, nil
}

type fakeInfo struct{ mode fs.FileMode }

func (i fakeInfo) Name() string       { return "" }
func (i fakeInfo) Size() int64        { return 0 }
func (i fakeInfo) Mode() fs.FileMode  { return i.mode }
func (i fakeInfo) ModTime() time.Time { return time.Time{} }
func (i fakeInfo) IsDir() bool        { return i.mode.IsDir() }
func (i fakeInfo) Sys() any           { return nil }

// HomeDir must pick the same directory as kubectl (client-go util/homedir).
func TestHomeDir(t *testing.T) {
	winEnv := map[string]string{`HOME`: `C:\h`, `HOMEDRIVE`: `D:`, `HOMEPATH`: `\hp`, `USERPROFILE`: `C:\Users\u`}
	cfg := func(home string) string { return filepath.Join(home, ".kube", "config") }
	dir := fs.ModeDir | 0o777
	tests := []struct {
		name string
		goos string
		env  map[string]string
		fs   fakeFS
		want string
	}{
		{"unix uses HOME", "linux", map[string]string{"HOME": "/home/a", "USERPROFILE": "/x"}, nil, "/home/a"},
		{"windows: first with a kubeconfig, HOME first", "windows", winEnv,
			fakeFS{cfg(`C:\h`): 0o666, cfg(`C:\Users\u`): 0o666}, `C:\h`},
		{"windows: HOMEDRIVE+HOMEPATH before USERPROFILE", "windows", winEnv,
			fakeFS{cfg(`D:\hp`): 0o666, cfg(`C:\Users\u`): 0o666}, `D:\hp`},
		{"windows: USERPROFILE with a kubeconfig", "windows", winEnv,
			fakeFS{cfg(`C:\Users\u`): 0o666, `C:\h`: dir}, `C:\Users\u`},
		{"windows: no kubeconfig, first writable dir, USERPROFILE before HOMEDRIVE", "windows", winEnv,
			fakeFS{`C:\Users\u`: dir, `D:\hp`: dir}, `C:\Users\u`},
		{"windows: no writable dir, first existing", "windows", winEnv,
			fakeFS{`D:\hp`: fs.ModeDir | 0o555}, `D:\hp`},
		{"windows: nothing exists, first set", "windows", map[string]string{`USERPROFILE`: `C:\Users\u`}, nil, `C:\Users\u`},
		{"windows: HOMEPATH without HOMEDRIVE is ignored", "windows", map[string]string{`HOMEPATH`: `\hp`}, nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			getenv := func(k string) string { return tt.env[k] }
			if got := HomeDir(tt.goos, getenv, tt.fs.stat); got != tt.want {
				t.Fatalf("HomeDir = %q, want %q", got, tt.want)
			}
		})
	}
}
