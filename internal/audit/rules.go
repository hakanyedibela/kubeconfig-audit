package audit

// Rule describes one check. The metadata feeds the README and SARIF output.
type Rule struct {
	ID          string
	Severity    Severity
	Title       string
	Remediation string
}

// Rules lists every check in ID order.
var Rules = []Rule{
	{"KCA001", Critical, "Client certificate grants system:masters",
		"Members of system:masters bypass RBAC and cannot be revoked short of rotating the cluster CA. Use a certificate for a normal group bound via RBAC, or short-lived OIDC credentials."},
	{"KCA002", High, "Client certificate has expired",
		"Request a new certificate, or remove the stale user entry."},
	{"KCA003", Medium, "Client certificate expires soon",
		"Renew the certificate before it expires to avoid losing access."},
	{"KCA004", Low, "Client certificate is long-lived",
		"Prefer certificates valid for a year or less; a leaked long-lived certificate stays usable for its whole lifetime."},
	{"KCA005", High, "Cluster CA certificate has expired",
		"Fetch the cluster's current CA bundle; an expired CA usually means this entry is stale."},
	{"KCA006", High, "TLS verification is disabled",
		"Remove insecure-skip-tls-verify and set certificate-authority-data, otherwise anyone on the network path can impersonate the API server."},
	{"KCA007", High, "API server is contacted over plain HTTP",
		"Use an https:// server URL; credentials sent over HTTP can be read by anyone on the network path."},
	{"KCA008", High, "Basic-auth password stored in the file",
		"Kubernetes removed basic auth in v1.19. Switch to certificates, OIDC or an exec plugin, and remove the password."},
	{"KCA009", High, "Bearer token never expires",
		"This token has no exp claim (typical for legacy service-account secrets) and works until it is revoked. Use short-lived tokens (kubectl create token) or an exec plugin."},
	{"KCA010", Medium, "Static bearer token stored in the file",
		"Anyone who can read this file can use the token. Prefer an exec plugin or short-lived credentials."},
	{"KCA011", Medium, "Client private key embedded in the file",
		"The file alone is enough to authenticate. Keep it chmod 600, never commit or share it, and prefer short-lived credentials."},
	{"KCA012", Info, "Credential plugin runs a local command",
		"kubectl runs this command whenever the context is used. Make sure you trust it, especially in kubeconfigs you received from others."},
	{"KCA013", Low, "Legacy auth-provider configured",
		"In-tree auth providers were removed from kubectl. Migrate to an exec credential plugin (e.g. kubelogin, gke-gcloud-auth-plugin)."},
	{"KCA014", Medium, "Context references a missing cluster or user",
		"Fix the reference or delete the context (kubectl config delete-context)."},
	{"KCA015", Low, "current-context does not exist",
		"Select an existing context with kubectl config use-context."},
	{"KCA016", Medium, "Kubeconfig is accessible by other users",
		"Restrict it to its owner: chmod 600 <file>."},
	{"KCA017", Medium, "Referenced file could not be audited",
		"Check that the referenced certificate or token file exists and is readable. Until then this entry is unaudited, so treat it as untrusted."},
	{"KCA018", Low, "Server or proxy URL cannot be used",
		"Fix the URL (proxies must use http, https or socks5); kubectl cannot use this cluster entry, and its transport security cannot be checked."},
	{"KCA019", Medium, "Token file is accessible by other users",
		"Restrict the token file to its owner: chmod 600 <file>."},
	{"KCA020", High, "Proxy URL contains credentials",
		"Remove the user name and password from proxy-url and authenticate to the proxy another way; rotate the password, it has been stored in plain text."},
	{"KCA021", Critical, "Proxy combined with disabled TLS verification",
		"Remove insecure-skip-tls-verify and set the cluster CA. Without verification, whoever runs the proxy can read and change all API traffic, including credentials."},
	{"KCA022", Info, "Cluster traffic goes through a proxy",
		"Confirm you trust this proxy. With TLS verification on it cannot read API traffic, but it sees which servers you connect to and when."},
	{"KCA023", Medium, "Client key file is accessible by other users",
		"Restrict the private key to its owner: chmod 600 <file>. If other users could read it, treat the key as compromised and replace the certificate."},
}

// RuleByID looks up a rule's metadata.
func RuleByID(id string) (Rule, bool) {
	for _, r := range Rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}
