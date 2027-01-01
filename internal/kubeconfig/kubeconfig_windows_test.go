//go:build windows

package kubeconfig

import (
	"errors"
	"testing"
	"time"
)

// A UNC path in a kubeconfig must never be touched: stat'ing it makes Windows
// connect over SMB and can send the user's NTLM hash to the host. 192.0.2.1
// is TEST-NET-1, so a regression shows up as a wrong error or a slow test,
// never as a connection to a real host.
func TestReferencedUNCPathsAreNotFollowed(t *testing.T) {
	p := writeFile(t, t.TempDir(), "config", `clusters:
- name: k
  cluster:
    certificate-authority: \\192.0.2.1\share\ca.pem
users:
- name: u
  user:
    tokenFile: //192.0.2.1/share/token
    client-key: \\192.0.2.1\share\client.key
`)

	start := time.Now()
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("Load took %v: it probably tried to reach the network", d)
	}
	u := cfg.Users[0].User
	for name, err := range map[string]error{
		"certificate-authority": cfg.Clusters[0].Cluster.CAErr,
		"tokenFile":             u.TokenFileErr,
		"client-key":            u.ClientKeyErr,
	} {
		if !errors.Is(err, ErrNetworkPath) {
			t.Errorf("%s: err = %v, want ErrNetworkPath", name, err)
		}
	}
}
