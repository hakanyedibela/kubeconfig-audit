package audit

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/hakanyedibela/kubeconfig-audit/internal/kubeconfig"
)

var now = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

func opts() Options { return Options{Now: now, WarnDays: 30} }

// certPEM creates a self-signed certificate at test time, so no key material
// is ever committed to the repository.
func certPEM(t *testing.T, org string, notBefore, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test", Organization: []string{org}},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func jwt(t *testing.T, claims map[string]any) string {
	t.Helper()
	enc := base64.RawURLEncoding
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return enc.EncodeToString([]byte(`{"alg":"RS256"}`)) + "." + enc.EncodeToString(payload) + ".c2ln"
}

func withUser(u kubeconfig.User) *kubeconfig.Config {
	return &kubeconfig.Config{Path: "cfg", Users: []kubeconfig.NamedUser{{Name: "u", User: u}}}
}

func withCluster(c kubeconfig.Cluster) *kubeconfig.Config {
	return &kubeconfig.Config{Path: "cfg", Clusters: []kubeconfig.NamedCluster{{Name: "k", Cluster: c}}}
}

func ruleIDs(fs []Finding) []string {
	ids := make([]string, 0, len(fs))
	for _, f := range fs {
		ids = append(ids, f.RuleID)
	}
	return ids
}

func assertRules(t *testing.T, got []Finding, want ...string) {
	t.Helper()
	if strings.Join(ruleIDs(got), ",") != strings.Join(want, ",") {
		t.Fatalf("rules = %v, want %v\nfindings: %+v", ruleIDs(got), want, got)
	}
}

func TestClientCertificateRules(t *testing.T) {
	day := 24 * time.Hour
	tests := []struct {
		name string
		pem  []byte
		want []string
	}{
		{"healthy", certPEM(t, "devs", now.Add(-day), now.Add(300*day)), nil},
		{"system:masters", certPEM(t, "system:masters", now.Add(-day), now.Add(300*day)), []string{"KCA001"}},
		{"expired", certPEM(t, "devs", now.Add(-10*day), now.Add(-day)), []string{"KCA002"}},
		{"expiring soon", certPEM(t, "devs", now.Add(-day), now.Add(5*day)), []string{"KCA003"}},
		{"long-lived", certPEM(t, "devs", now.Add(-day), now.Add(3650*day)), []string{"KCA004"}},
		{"unparseable", []byte("not a certificate"), []string{"KCA017"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Run([]*kubeconfig.Config{withUser(kubeconfig.User{ClientCertificatePEM: tt.pem})}, opts())
			assertRules(t, got, tt.want...)
		})
	}
}

func TestUnreadableClientCertificateIsReported(t *testing.T) {
	u := kubeconfig.User{ClientCertificate: "/missing.crt", ClientCertificateErr: fs.ErrNotExist}
	assertRules(t, Run([]*kubeconfig.Config{withUser(u)}, opts()), "KCA017")
}

func TestCARules(t *testing.T) {
	day := 24 * time.Hour
	expired := certPEM(t, "ca", now.Add(-10*day), now.Add(-day))
	valid := certPEM(t, "ca", now.Add(-day), now.Add(3650*day))

	got := Run([]*kubeconfig.Config{withCluster(kubeconfig.Cluster{Server: "https://x", CAPEM: append(valid, expired...)})}, opts())
	assertRules(t, got, "KCA005")

	// A long CA lifetime is normal and must not be reported.
	assertRules(t, Run([]*kubeconfig.Config{withCluster(kubeconfig.Cluster{Server: "https://x", CAPEM: valid})}, opts()))
}

func TestTransportRules(t *testing.T) {
	tests := []struct {
		name string
		c    kubeconfig.Cluster
		want []string
	}{
		{"https", kubeconfig.Cluster{Server: "https://x:6443"}, nil},
		{"skip verify", kubeconfig.Cluster{Server: "https://x", InsecureSkipTLSVerify: true}, []string{"KCA006"}},
		{"plain http", kubeconfig.Cluster{Server: "http://x:8080"}, []string{"KCA007"}},
		{"http upper case", kubeconfig.Cluster{Server: "HTTP://x"}, []string{"KCA007"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, Run([]*kubeconfig.Config{withCluster(tt.c)}, opts()), tt.want...)
		})
	}
}

func TestCredentialRules(t *testing.T) {
	tests := []struct {
		name string
		u    kubeconfig.User
		want []string
	}{
		{"basic auth", kubeconfig.User{Username: "admin", Password: "pw"}, []string{"KCA008"}},
		{"jwt without exp", kubeconfig.User{Token: jwt(t, map[string]any{"sub": "system:serviceaccount:x:y"})}, []string{"KCA009"}},
		{"jwt with exp", kubeconfig.User{Token: jwt(t, map[string]any{"exp": now.Add(time.Hour).Unix()})}, []string{"KCA010"}},
		{"opaque token", kubeconfig.User{Token: "abcdef0123456789"}, []string{"KCA010"}}, // gitleaks:allow (dummy test fixture)
		{"embedded key", kubeconfig.User{ClientKeyData: "a2V5"}, []string{"KCA011"}},
		{"exec plugin", kubeconfig.User{Exec: &kubeconfig.ExecConfig{Command: "aws"}}, []string{"KCA012"}},
		{"auth-provider", kubeconfig.User{AuthProvider: &kubeconfig.AuthProvider{Name: "oidc"}}, []string{"KCA013"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, Run([]*kubeconfig.Config{withUser(tt.u)}, opts()), tt.want...)
		})
	}
}

func TestTokenFileRules(t *testing.T) {
	noExp := jwt(t, map[string]any{"sub": "system:serviceaccount:x:y"})
	withExp := jwt(t, map[string]any{"exp": now.Add(time.Hour).Unix()})
	tests := []struct {
		name string
		u    kubeconfig.User
		want []string
	}{
		{"jwt with exp", kubeconfig.User{TokenFile: "t", TokenFileData: []byte(withExp + "\n")}, nil},
		{"opaque token", kubeconfig.User{TokenFile: "t", TokenFileData: []byte("opaque")}, nil},
		// Token files usually end with a newline; it must not hide a missing exp.
		{"jwt without exp", kubeconfig.User{TokenFile: "t", TokenFileData: []byte(noExp + "\n")}, []string{"KCA009"}},
		{"unreadable", kubeconfig.User{TokenFile: "t", TokenFileErr: fs.ErrNotExist}, []string{"KCA017"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, Run([]*kubeconfig.Config{withUser(tt.u)}, opts()), tt.want...)
		})
	}
}

func TestTokenFilePermissions(t *testing.T) {
	u := kubeconfig.User{TokenFile: "t", TokenFileData: []byte("opaque"), TokenFileExposure: exposed}
	assertRules(t, Run([]*kubeconfig.Config{withUser(u)}, opts()), "KCA019")
}

func TestUnreadableTokenFileIsGeneric(t *testing.T) {
	u := kubeconfig.User{TokenFile: "t", TokenFileErr: &fs.PathError{Op: "open", Path: "/etc/shadow", Err: fs.ErrPermission}}
	got := Run([]*kubeconfig.Config{withUser(u)}, opts())
	if len(got) != 1 || got[0].Severity != Medium || !strings.Contains(got[0].Message, "token file unreadable: permission denied") {
		t.Fatalf("got %+v", got)
	}
}

func TestClientKeyFileRules(t *testing.T) {
	tests := []struct {
		name string
		u    kubeconfig.User
		want []string
	}{
		{"owner only", kubeconfig.User{ClientKey: "k"}, nil},
		{"exposed", kubeconfig.User{ClientKey: "k", ClientKeyExposure: exposed}, []string{"KCA023"}},
		{"permissions unknown", kubeconfig.User{ClientKey: "k", ClientKeyExposure: kubeconfig.Exposure{Err: fs.ErrPermission}}, []string{"KCA017"}},
		{"missing", kubeconfig.User{ClientKey: "k", ClientKeyErr: fs.ErrNotExist}, []string{"KCA017"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, Run([]*kubeconfig.Config{withUser(tt.u)}, opts()), tt.want...)
		})
	}
}

func TestUnreadableClientKeyIsGeneric(t *testing.T) {
	u := kubeconfig.User{ClientKey: "k", ClientKeyErr: &fs.PathError{Op: "stat", Path: "/root/.kube/key", Err: fs.ErrPermission}}
	got := Run([]*kubeconfig.Config{withUser(u)}, opts())
	if len(got) != 1 || !strings.Contains(got[0].Message, "client key file unreadable: permission denied") || strings.Contains(got[0].Message, "/root") {
		t.Fatalf("got %+v", got)
	}
}

func TestNetworkPathMessage(t *testing.T) {
	u := kubeconfig.User{TokenFile: `\\host\share\t`, TokenFileErr: fmt.Errorf("x: %w", kubeconfig.ErrNetworkPath)}
	got := Run([]*kubeconfig.Config{withUser(u)}, opts())
	if len(got) != 1 || got[0].RuleID != "KCA017" || !strings.Contains(got[0].Message, "network path not followed") {
		t.Fatalf("got %+v", got)
	}
}

func TestProxyRules(t *testing.T) {
	tests := []struct {
		name string
		c    kubeconfig.Cluster
		want []string
	}{
		{"no proxy", kubeconfig.Cluster{Server: "https://x"}, nil},
		{"http proxy", kubeconfig.Cluster{Server: "https://x", ProxyURL: "http://proxy:3128"}, []string{"KCA022"}},
		{"socks5 proxy", kubeconfig.Cluster{Server: "https://x", ProxyURL: "socks5://proxy:1080"}, []string{"KCA022"}},
		{"credentials", kubeconfig.Cluster{Server: "https://x", ProxyURL: "http://user:pw@proxy:3128"}, []string{"KCA020", "KCA022"}},
		{"username only", kubeconfig.Cluster{Server: "https://x", ProxyURL: "https://user@proxy"}, []string{"KCA020", "KCA022"}},
		{"proxy and skip verify", kubeconfig.Cluster{Server: "https://x", ProxyURL: "http://proxy:3128", InsecureSkipTLSVerify: true},
			[]string{"KCA021", "KCA006", "KCA022"}},
		{"unsupported scheme", kubeconfig.Cluster{Server: "https://x", ProxyURL: "ftp://proxy"}, []string{"KCA018"}},
		{"no scheme", kubeconfig.Cluster{Server: "https://x", ProxyURL: "proxy:3128"}, []string{"KCA018"}},
		{"unparseable", kubeconfig.Cluster{Server: "https://x", ProxyURL: "http://a b%zz"}, []string{"KCA018"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertRules(t, Run([]*kubeconfig.Config{withCluster(tt.c)}, opts()), tt.want...)
		})
	}
}

func TestProxyFindingsNeverContainCredentials(t *testing.T) {
	for _, proxy := range []string{
		"http://proxyuser-value:proxypass-value@proxy:3128",
		"proxyuser-value:proxypass-value@proxy:3128", // no scheme: url.Parse reads the user name as the scheme
		"http://proxyuser-value:proxypass-value@a b%zz",
	} {
		for _, f := range Run([]*kubeconfig.Config{withCluster(kubeconfig.Cluster{Server: "https://x", ProxyURL: proxy})}, opts()) {
			blob, _ := json.Marshal(f)
			if strings.Contains(string(blob), "proxypass-value") || strings.Contains(string(blob), "proxyuser-value") {
				t.Fatalf("finding %s leaks proxy credentials: %s", f.RuleID, blob)
			}
		}
	}
}

func TestReferencesResolveAcrossFiles(t *testing.T) {
	a := &kubeconfig.Config{
		Path: "a", CurrentContext: "ctx",
		Contexts: []kubeconfig.NamedContext{{Name: "ctx", Context: kubeconfig.Context{Cluster: "k", User: "u"}}},
	}
	b := &kubeconfig.Config{
		Path:     "b",
		Clusters: []kubeconfig.NamedCluster{{Name: "k", Cluster: kubeconfig.Cluster{Server: "https://x"}}},
		Users:    []kubeconfig.NamedUser{{Name: "u", User: kubeconfig.User{Exec: &kubeconfig.ExecConfig{Command: "x"}}}},
	}
	// Only the exec plugin info finding; the cross-file references are fine.
	assertRules(t, Run([]*kubeconfig.Config{a, b}, opts()), "KCA012")
}

func TestDanglingReferences(t *testing.T) {
	cfg := &kubeconfig.Config{
		Path: "a", CurrentContext: "gone",
		Contexts: []kubeconfig.NamedContext{{Name: "ctx", Context: kubeconfig.Context{Cluster: "nope", User: "nobody"}}},
	}
	got := Run([]*kubeconfig.Config{cfg}, opts())
	assertRules(t, got, "KCA014", "KCA014", "KCA015")
}

func TestFilePermissions(t *testing.T) {
	cfg := &kubeconfig.Config{Path: "a", Exposure: exposed}
	got := Run([]*kubeconfig.Config{cfg}, opts())
	assertRules(t, got, "KCA016")
	if got[0].Message != exposed.Who {
		t.Fatalf("message = %q, want the loader's description %q", got[0].Message, exposed.Who)
	}
}

// Permissions that cannot be checked must not look fine (fail closed).
func TestUncheckablePermissionsAreReported(t *testing.T) {
	denied := kubeconfig.Exposure{Err: &fs.PathError{Op: "GetNamedSecurityInfo", Path: `C:\secret`, Err: fs.ErrPermission}}
	cfg := &kubeconfig.Config{Path: "a", Exposure: denied}
	cfg.Users = []kubeconfig.NamedUser{{Name: "u", User: kubeconfig.User{TokenFile: "t", TokenFileData: []byte("x"), TokenFileExposure: denied}}}
	got := Run([]*kubeconfig.Config{cfg}, opts())
	assertRules(t, got, "KCA017", "KCA017")
	for _, f := range got {
		if !strings.Contains(f.Message, "permissions could not be checked: permission denied") || strings.Contains(f.Message, "secret") {
			t.Errorf("message = %q", f.Message)
		}
	}
}

// exposed is what the loader reports for a file others can access; the audit
// rules are platform-independent and only pass the description on.
var exposed = kubeconfig.Exposure{Who: "mode is 0644; group or others can access it"}

func TestFindingsSortedBySeverity(t *testing.T) {
	u := kubeconfig.User{
		Exec:                 &kubeconfig.ExecConfig{Command: "x"},                                     // info
		Password:             "pw",                                                                     // high
		ClientCertificatePEM: certPEM(t, "system:masters", now.Add(-time.Hour), now.Add(24*time.Hour)), // critical + medium
	}
	got := Run([]*kubeconfig.Config{withUser(u)}, opts())
	for i := 1; i < len(got); i++ {
		if got[i].Severity > got[i-1].Severity {
			t.Fatalf("not sorted by severity: %v", got)
		}
	}
	if got[0].RuleID != "KCA001" {
		t.Fatalf("first finding = %s, want KCA001", got[0].RuleID)
	}
}

func TestFindingsNeverContainSecrets(t *testing.T) {
	secrets := []string{"p4ssw0rd-value", "opaque-token-value", "a2V5LWRhdGEtdmFsdWU", "env-secret-value", "arg-secret-value"} // gitleaks:allow (dummy test fixture)
	u := kubeconfig.User{
		Username:      "admin",
		Password:      secrets[0],
		Token:         secrets[1],
		ClientKeyData: secrets[2],
		Exec: &kubeconfig.ExecConfig{
			Command: "get-creds",
			Args:    []string{"--token=" + secrets[4]},
			Env:     []kubeconfig.ExecEnv{{Name: "SECRET", Value: secrets[3]}},
		},
	}
	for _, f := range Run([]*kubeconfig.Config{withUser(u)}, opts()) {
		blob, _ := json.Marshal(f)
		for _, s := range secrets {
			if strings.Contains(string(blob), s) {
				t.Fatalf("finding %s leaks %q: %s", f.RuleID, s, blob)
			}
		}
	}
}

func TestEveryRuleHasMetadata(t *testing.T) {
	for _, id := range []string{"KCA001", "KCA002", "KCA003", "KCA004", "KCA005", "KCA006", "KCA007", "KCA008",
		"KCA009", "KCA010", "KCA011", "KCA012", "KCA013", "KCA014", "KCA015", "KCA016", "KCA017", "KCA018",
		"KCA019", "KCA020", "KCA021", "KCA022", "KCA023"} {
		r, ok := RuleByID(id)
		if !ok || r.Title == "" || r.Remediation == "" {
			t.Errorf("rule %s missing or incomplete: %+v", id, r)
		}
	}
}

func TestParseSeverity(t *testing.T) {
	for _, s := range []string{"info", "low", "medium", "high", "critical"} {
		sev, err := ParseSeverity(s)
		if err != nil || sev.String() != s {
			t.Errorf("ParseSeverity(%q) = %v, %v", s, sev, err)
		}
	}
	if _, err := ParseSeverity("bogus"); err == nil {
		t.Error("expected error for unknown severity")
	}
}

func TestMalformedServerURL(t *testing.T) {
	assertRules(t, Run([]*kubeconfig.Config{withCluster(kubeconfig.Cluster{Server: "http://host:80x"})}, opts()), "KCA007")
	assertRules(t, Run([]*kubeconfig.Config{withCluster(kubeconfig.Cluster{Server: "https://a b%zz"})}, opts()), "KCA018")
}

func TestUnauditableCertificateIsMedium(t *testing.T) {
	got := Run([]*kubeconfig.Config{withUser(kubeconfig.User{ClientCertificatePEM: []byte("junk")})}, opts())
	if len(got) != 1 || got[0].Severity != Medium {
		t.Fatalf("got %+v", got)
	}
}

func TestReadErrorsAreGeneric(t *testing.T) {
	u := kubeconfig.User{ClientCertificateErr: &fs.PathError{Op: "open", Path: "/etc/shadow", Err: fs.ErrPermission}}
	got := Run([]*kubeconfig.Config{withUser(u)}, opts())
	if len(got) != 1 || !strings.Contains(got[0].Message, "permission denied") || strings.Contains(got[0].Message, "open ") {
		t.Fatalf("got %+v", got)
	}
}

func TestFindingsStripControlAndFormatCharacters(t *testing.T) {
	cfg := withUser(kubeconfig.User{Password: "x"})
	cfg.Users[0].Name = "adm\u202Enimda\x1b[31m"
	for _, f := range Run([]*kubeconfig.Config{cfg}, opts()) {
		if strings.ContainsAny(f.Entry+f.Message, "\u202E\x1b") {
			t.Fatalf("unsanitized finding: %q", f.Entry)
		}
	}
}
