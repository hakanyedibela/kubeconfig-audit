package audit

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/hakanyedibela/kubeconfig-audit/internal/kubeconfig"
)

func checkCluster(file string, nc kubeconfig.NamedCluster, o Options) []Finding {
	entry := "cluster " + nc.Name
	c := nc.Cluster
	var out []Finding
	if c.InsecureSkipTLSVerify {
		out = append(out, newFinding("KCA006", file, entry, "insecure-skip-tls-verify is true"))
	}
	u, err := url.Parse(c.Server)
	switch {
	case err != nil && strings.HasPrefix(strings.ToLower(strings.TrimSpace(c.Server)), "http://"):
		// Malformed, but clearly plain HTTP: don't let a typo hide the finding.
		out = append(out, newFinding("KCA007", file, entry, "server URL is malformed and uses plain HTTP"))
	case err != nil:
		out = append(out, newFinding("KCA018", file, entry, "server URL cannot be parsed"))
	case strings.EqualFold(u.Scheme, "http"):
		out = append(out, newFinding("KCA007", file, entry, "server %s uses plain HTTP", u.Host))
	}
	return append(out, checkCA(file, entry, c.CAPEM, c.CAErr, o)...)
}

func checkUser(file string, nu kubeconfig.NamedUser, o Options) []Finding {
	entry := "user " + nu.Name
	u := nu.User
	out := checkClientCert(file, entry, u.ClientCertificatePEM, u.ClientCertificateErr, o)

	if u.Password != "" {
		out = append(out, newFinding("KCA008", file, entry, "basic-auth password for username %q is stored in the file", u.Username))
	}
	if u.Token != "" {
		if isNonExpiringJWT(u.Token) {
			out = append(out, newFinding("KCA009", file, entry, "bearer token is a JWT without an exp claim"))
		} else {
			out = append(out, newFinding("KCA010", file, entry, "bearer token is stored in the file"))
		}
	}
	if u.ClientKeyData != "" {
		out = append(out, newFinding("KCA011", file, entry, "client-key-data holds the private key inline"))
	}
	if u.Exec != nil {
		// Only the program name: arguments and env values may carry secrets.
		out = append(out, newFinding("KCA012", file, entry, "runs %q (%d args, %d env vars) to obtain credentials",
			filepath.Base(u.Exec.Command), len(u.Exec.Args), len(u.Exec.Env)))
	}
	if u.AuthProvider != nil {
		out = append(out, newFinding("KCA013", file, entry, "uses removed auth-provider %q", u.AuthProvider.Name))
	}
	return out
}

// isNonExpiringJWT decodes (never verifies) a JWT payload and reports whether
// it lacks an exp claim. Non-JWT tokens return false.
func isNonExpiringJWT(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return false
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return false
	}
	_, hasExp := claims["exp"]
	return !hasExp
}

func checkReferences(cfgs []*kubeconfig.Config) []Finding {
	clusters, users, contexts := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, cfg := range cfgs {
		for _, c := range cfg.Clusters {
			clusters[c.Name] = true
		}
		for _, u := range cfg.Users {
			users[u.Name] = true
		}
		for _, c := range cfg.Contexts {
			contexts[c.Name] = true
		}
	}

	var out []Finding
	for _, cfg := range cfgs {
		for _, c := range cfg.Contexts {
			entry := "context " + c.Name
			if c.Context.Cluster != "" && !clusters[c.Context.Cluster] {
				out = append(out, newFinding("KCA014", cfg.Path, entry, "cluster %q is not defined", c.Context.Cluster))
			}
			if c.Context.User != "" && !users[c.Context.User] {
				out = append(out, newFinding("KCA014", cfg.Path, entry, "user %q is not defined", c.Context.User))
			}
		}
	}
	// kubectl takes current-context from the first file that sets one.
	for _, cfg := range cfgs {
		if cfg.CurrentContext == "" {
			continue
		}
		if !contexts[cfg.CurrentContext] {
			out = append(out, newFinding("KCA015", cfg.Path, "current-context", "context %q is not defined", cfg.CurrentContext))
		}
		break
	}
	return out
}

func checkPermissions(cfg *kubeconfig.Config) []Finding {
	if runtime.GOOS == "windows" {
		return nil // Windows ACLs are not reflected in the permission bits
	}
	if perm := cfg.Mode.Perm(); perm&0o077 != 0 {
		return []Finding{newFinding("KCA016", cfg.Path, "file", "mode is %04o; group or others can access it", perm)}
	}
	return nil
}
