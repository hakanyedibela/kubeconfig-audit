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
	out = append(out, checkProxy(file, entry, c)...)
	return append(out, checkCA(file, entry, c.CAPEM, c.CAErr, o)...)
}

// proxySchemes are the proxy-url schemes client-go accepts.
var proxySchemes = map[string]bool{"http": true, "https": true, "socks5": true}

// checkProxy audits proxy-url. Messages show only the scheme and host of a
// valid URL: user info is a secret, and in a malformed URL even the parsed
// "scheme" may be a user name ("user:pass@host" parses as scheme "user").
func checkProxy(file, entry string, c kubeconfig.Cluster) []Finding {
	if c.ProxyURL == "" {
		return nil
	}
	u, err := url.Parse(c.ProxyURL)
	switch {
	case err != nil:
		return []Finding{newFinding("KCA018", file, entry, "proxy URL cannot be parsed")}
	case !proxySchemes[u.Scheme]:
		return []Finding{newFinding("KCA018", file, entry, "proxy URL has an unsupported scheme (kubectl accepts http, https and socks5)")}
	case u.Host == "":
		return []Finding{newFinding("KCA018", file, entry, "proxy URL has no host")}
	}

	var out []Finding
	if u.User != nil {
		out = append(out, newFinding("KCA020", file, entry, "proxy URL for %s embeds credentials", u.Host))
	}
	if c.InsecureSkipTLSVerify {
		out = append(out, newFinding("KCA021", file, entry, "traffic goes through proxy %s with TLS verification disabled", u.Host))
	}
	return append(out, newFinding("KCA022", file, entry, "traffic goes through %s proxy %s", u.Scheme, u.Host))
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
	out = append(out, checkTokenFile(file, entry, u)...)
	out = append(out, checkClientKeyFile(file, entry, u)...)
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
// checkTokenFile audits the content and permissions of tokenFile. Pointing to
// a file is the recommended pattern (e.g. a projected service-account token),
// so unlike an inline token it is not a finding by itself.
func checkTokenFile(file, entry string, u kubeconfig.User) []Finding {
	if u.TokenFile == "" {
		return nil
	}
	if u.TokenFileErr != nil {
		return []Finding{newFinding("KCA017", file, entry, "token file unreadable: %s", describeReadErr(u.TokenFileErr))}
	}
	var out []Finding
	if isNonExpiringJWT(strings.TrimSpace(string(u.TokenFileData))) {
		out = append(out, newFinding("KCA009", file, entry, "token file holds a JWT without an exp claim"))
	}
	if runtime.GOOS != "windows" { // Windows ACLs are not reflected in the permission bits
		if perm := u.TokenFileMode.Perm(); perm&0o077 != 0 {
			out = append(out, newFinding("KCA019", file, entry, "token file mode is %04o; group or others can access it", perm))
		}
	}
	return out
}

// checkClientKeyFile audits the permissions of the client-key file.
func checkClientKeyFile(file, entry string, u kubeconfig.User) []Finding {
	if u.ClientKey == "" {
		return nil
	}
	if u.ClientKeyErr != nil {
		return []Finding{newFinding("KCA017", file, entry, "client key file unreadable: %s", describeReadErr(u.ClientKeyErr))}
	}
	if runtime.GOOS == "windows" { // Windows ACLs are not reflected in the permission bits
		return nil
	}
	if perm := u.ClientKeyMode.Perm(); perm&0o077 != 0 {
		return []Finding{newFinding("KCA023", file, entry, "client key file mode is %04o; group or others can access it", perm)}
	}
	return nil
}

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
