package audit

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"slices"
	"time"

	"github.com/hakanyedibela/kubeconfig-audit/internal/kubeconfig"
)

// maxClientCertLifetime matches the CA/Browser Forum limit for public TLS
// certificates; kubeadm's one-year client certificates stay below it.
const maxClientCertLifetime = 397 * 24 * time.Hour

const systemMasters = "system:masters"

var errNoCertificate = errors.New("no PEM certificate found")

func parseCerts(pemBytes []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	rest := pemBytes
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errNoCertificate
	}
	return certs, nil
}

func checkClientCert(file, entry string, pemBytes []byte, readErr error, o Options) []Finding {
	if readErr != nil {
		return []Finding{newFinding("KCA017", file, entry, "client certificate unreadable: %s", describeReadErr(readErr))}
	}
	if len(pemBytes) == 0 {
		return nil
	}
	certs, err := parseCerts(pemBytes)
	if err != nil {
		return []Finding{newFinding("KCA017", file, entry, "client certificate unparseable: %v", err)}
	}

	c := certs[0]
	var out []Finding
	if slices.Contains(c.Subject.Organization, systemMasters) {
		out = append(out, newFinding("KCA001", file, entry,
			"client certificate %q is in group system:masters (unrevocable cluster-admin)", c.Subject.CommonName))
	}
	switch {
	case o.Now.After(c.NotAfter):
		out = append(out, newFinding("KCA002", file, entry, "client certificate expired on %s", day(c.NotAfter)))
	case c.NotAfter.Sub(o.Now) < time.Duration(o.WarnDays)*24*time.Hour:
		out = append(out, newFinding("KCA003", file, entry, "client certificate expires in %d days (%s)",
			int(c.NotAfter.Sub(o.Now).Hours()/24), day(c.NotAfter)))
	}
	if life := c.NotAfter.Sub(c.NotBefore); life > maxClientCertLifetime {
		out = append(out, newFinding("KCA004", file, entry, "client certificate is valid for %d days (until %s)",
			int(life.Hours()/24), day(c.NotAfter)))
	}
	return out
}

func checkCA(file, entry string, pemBytes []byte, readErr error, o Options) []Finding {
	if readErr != nil {
		return []Finding{newFinding("KCA017", file, entry, "CA certificate unreadable: %s", describeReadErr(readErr))}
	}
	if len(pemBytes) == 0 {
		return nil
	}
	certs, err := parseCerts(pemBytes)
	if err != nil {
		return []Finding{newFinding("KCA017", file, entry, "CA certificate unparseable: %v", err)}
	}
	var out []Finding
	for _, c := range certs {
		if o.Now.After(c.NotAfter) {
			out = append(out, newFinding("KCA005", file, entry, "CA certificate %q expired on %s", c.Subject.CommonName, day(c.NotAfter)))
		}
	}
	return out
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02") }

// describeReadErr reduces a read error to a category. OS error text adds
// nothing for the user but tells CI logs about the runner's filesystem.
func describeReadErr(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "file not found"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, kubeconfig.ErrNetworkPath):
		return "network path not followed"
	case errors.Is(err, kubeconfig.ErrNotRegular):
		return "not a regular file"
	case errors.Is(err, kubeconfig.ErrTooLarge):
		return "file exceeds size limit"
	case errors.Is(err, kubeconfig.ErrReadBudget):
		return "data budget for referenced files exceeded"
	default:
		return "unreadable"
	}
}
