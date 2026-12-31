// Package kubeconfig loads kubeconfig files into minimal structs for auditing.
//
// It deliberately does not use client-go: the auditor needs the raw, unmerged
// content of each file, and a much smaller dependency tree.
package kubeconfig

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"

	"go.yaml.in/yaml/v3"
)

// MaxFileSize bounds every file read (kubeconfigs and referenced certificate
// files). Real kubeconfigs are a few KiB; the cap stops a hostile path such as
// /dev/zero or a huge file from exhausting memory.
const MaxFileSize = 10 << 20

// ErrTooLarge is returned when a file exceeds MaxFileSize.
var ErrTooLarge = errors.New("file exceeds size limit")

// Config is one kubeconfig file as written on disk.
type Config struct {
	Path           string         `yaml:"-"`
	Mode           fs.FileMode    `yaml:"-"`
	CurrentContext string         `yaml:"current-context"`
	Clusters       []NamedCluster `yaml:"clusters"`
	Users          []NamedUser    `yaml:"users"`
	Contexts       []NamedContext `yaml:"contexts"`
}

// NamedCluster is an entry of the clusters list.
type NamedCluster struct {
	Name    string  `yaml:"name"`
	Cluster Cluster `yaml:"cluster"`
}

// Cluster holds the connection settings of a cluster entry.
type Cluster struct {
	Server                   string `yaml:"server"`
	InsecureSkipTLSVerify    bool   `yaml:"insecure-skip-tls-verify"`
	CertificateAuthority     string `yaml:"certificate-authority"`
	CertificateAuthorityData string `yaml:"certificate-authority-data"`

	// CAPEM is the decoded CA bundle (from -data or the referenced file).
	CAPEM []byte `yaml:"-"`
	// CAErr records why the CA could not be read or decoded.
	CAErr error `yaml:"-"`
}

// NamedUser is an entry of the users list.
type NamedUser struct {
	Name string `yaml:"name"`
	User User   `yaml:"user"`
}

// User holds the credentials of a user entry.
type User struct {
	ClientCertificate     string        `yaml:"client-certificate"`
	ClientCertificateData string        `yaml:"client-certificate-data"`
	ClientKey             string        `yaml:"client-key"`
	ClientKeyData         string        `yaml:"client-key-data"`
	Token                 string        `yaml:"token"`
	TokenFile             string        `yaml:"tokenFile"`
	Username              string        `yaml:"username"`
	Password              string        `yaml:"password"`
	Exec                  *ExecConfig   `yaml:"exec"`
	AuthProvider          *AuthProvider `yaml:"auth-provider"`

	// ClientCertificatePEM is the decoded client certificate.
	ClientCertificatePEM []byte `yaml:"-"`
	// ClientCertificateErr records why it could not be read or decoded.
	ClientCertificateErr error `yaml:"-"`
}

// ExecConfig is a credential plugin: a command kubectl would run.
type ExecConfig struct {
	Command string    `yaml:"command"`
	Args    []string  `yaml:"args"`
	Env     []ExecEnv `yaml:"env"`
}

// ExecEnv is an environment variable passed to an exec plugin.
type ExecEnv struct {
	Name  string `yaml:"name"`
	Value string `yaml:"value"`
}

// AuthProvider is the legacy, in-tree auth provider configuration.
type AuthProvider struct {
	Name string `yaml:"name"`
}

// NamedContext is an entry of the contexts list.
type NamedContext struct {
	Name    string  `yaml:"name"`
	Context Context `yaml:"context"`
}

// Context binds a cluster to a user.
type Context struct {
	Cluster   string `yaml:"cluster"`
	User      string `yaml:"user"`
	Namespace string `yaml:"namespace"`
}

// DefaultPaths returns the files kubectl would read: the entries of the
// KUBECONFIG list, or ~/.kube/config when it is unset.
func DefaultPaths(kubeconfigEnv, home string) []string {
	var paths []string
	for _, p := range filepath.SplitList(kubeconfigEnv) {
		if p != "" {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		paths = []string{filepath.Join(home, ".kube", "config")}
	}
	return paths
}

// Load reads and parses one kubeconfig file. Certificate files it references
// are read too; a problem with one of them is recorded on the entry instead
// of failing the whole load.
func Load(path string) (*Config, error) {
	data, mode, err := readBounded(path)
	if err != nil {
		return nil, err
	}

	cfg := &Config{}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, sanitizeParseError(path, err)
	}
	cfg.Path = path
	cfg.Mode = mode

	dir := filepath.Dir(path)
	for i := range cfg.Clusters {
		c := &cfg.Clusters[i].Cluster
		c.CAPEM, c.CAErr = resolvePEM(c.CertificateAuthorityData, c.CertificateAuthority, dir)
	}
	for i := range cfg.Users {
		u := &cfg.Users[i].User
		u.ClientCertificatePEM, u.ClientCertificateErr = resolvePEM(u.ClientCertificateData, u.ClientCertificate, dir)
	}
	return cfg, nil
}

// readBounded reads a regular file of at most MaxFileSize bytes.
func readBounded(path string) ([]byte, fs.FileMode, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close() // read-only; a close error cannot lose data

	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s: not a regular file", path)
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxFileSize+1))
	if err != nil {
		return nil, 0, err
	}
	if len(data) > MaxFileSize {
		return nil, 0, fmt.Errorf("%s: %w (%d bytes)", path, ErrTooLarge, MaxFileSize)
	}
	return data, info.Mode(), nil
}

// resolvePEM returns certificate bytes from inline base64 data, or from a
// file path resolved relative to the kubeconfig's directory (kubectl's rule).
func resolvePEM(inlineB64, file, dir string) ([]byte, error) {
	switch {
	case inlineB64 != "":
		b, err := base64.StdEncoding.DecodeString(inlineB64)
		if err != nil {
			return nil, errors.New("inline certificate data is not valid base64")
		}
		return b, nil
	case file != "":
		if !filepath.IsAbs(file) {
			file = filepath.Join(dir, file)
		}
		b, _, err := readBounded(file)
		return b, err
	default:
		return nil, nil
	}
}

var lineRe = regexp.MustCompile(`line (\d+)`)

// sanitizeParseError keeps only the line number of a YAML error. The YAML
// library quotes offending values in its messages, and in a kubeconfig such a
// value may be a token or key.
func sanitizeParseError(path string, err error) error {
	if m := lineRe.FindStringSubmatch(err.Error()); m != nil {
		return fmt.Errorf("%s: invalid kubeconfig at line %s", path, m[1])
	}
	return fmt.Errorf("%s: invalid kubeconfig", path)
}
