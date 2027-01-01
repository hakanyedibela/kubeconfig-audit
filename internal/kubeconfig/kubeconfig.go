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
	"runtime"
	"strings"

	"go.yaml.in/yaml/v3"
)

// MaxFileSize bounds every file read (kubeconfigs and referenced certificate
// files). Real kubeconfigs are a few KiB; the cap stops a hostile path such as
// /dev/zero or a huge file from exhausting memory.
const MaxFileSize = 10 << 20

// MaxReferencedBytes bounds the data from certificates and token files that
// one Load hands to the auditor, counted per reference (a file referenced 1000
// times counts 1000 times), because every reference is parsed again.
const MaxReferencedBytes = 64 << 20

// MaxTokenFileSize bounds a token file. Real bearer tokens are a few KiB.
const MaxTokenFileSize = 64 << 10

// MaxEntries bounds clusters + users + contexts in one file.
const MaxEntries = 10000

var (
	// ErrTooLarge is returned when a file exceeds MaxFileSize.
	ErrTooLarge = errors.New("file exceeds size limit")
	// ErrReadBudget is recorded on entries once MaxReferencedBytes is used up.
	ErrReadBudget = errors.New("referenced file data budget exceeded")
	// ErrTooManyEntries is returned when a file exceeds MaxEntries.
	ErrTooManyEntries = errors.New("too many entries")
	// ErrNotRegular is returned for directories, devices, FIFOs and sockets.
	ErrNotRegular = errors.New("not a regular file")
	// ErrNetworkPath is recorded for referenced UNC/device paths on Windows,
	// which are never touched (see isNetworkPath).
	ErrNetworkPath = errors.New("network path not followed")
)

// Exposure says who besides the owner can access a file. It is filled in by
// the loader, from the permission bits on Unix and from the access list on
// Windows, so the audit rules need no platform knowledge.
type Exposure struct {
	// Who describes the access others have, e.g. "mode is 0644; group or
	// others can access it". Empty means only the owner (and, on Windows,
	// SYSTEM and Administrators) can access the file.
	Who string
	// Err means the permissions could not be checked.
	Err error
}

func exposureOf(path string, mode fs.FileMode) Exposure {
	who, err := exposure(path, mode)
	return Exposure{Who: who, Err: err}
}

// Config is one kubeconfig file as written on disk.
type Config struct {
	Path           string         `yaml:"-"`
	Exposure       Exposure       `yaml:"-"`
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
	ProxyURL                 string `yaml:"proxy-url"`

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

	// TokenFileData is the content of TokenFile. It is a secret: the auditor
	// may inspect it but must never print it.
	TokenFileData []byte `yaml:"-"`
	// TokenFileExposure says who else can access TokenFile.
	TokenFileExposure Exposure `yaml:"-"`
	// TokenFileErr records why TokenFile could not be read.
	TokenFileErr error `yaml:"-"`

	// ClientKeyExposure says who else can access the ClientKey file. The key
	// itself is never opened: the auditor only needs its permissions.
	ClientKeyExposure Exposure `yaml:"-"`
	// ClientKeyErr records why ClientKey could not be stat'ed.
	ClientKeyErr error `yaml:"-"`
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

// HomeDir returns the home directory kubectl uses (client-go util/homedir).
// On Windows it prefers, in order, HOME, HOMEDRIVE+HOMEPATH and USERPROFILE
// if one holds a .kube\config; else the first writable directory of HOME,
// USERPROFILE and HOMEDRIVE+HOMEPATH; else the first that exists; else the
// first that is set. goos, getenv and stat are parameters so every branch is
// testable on any platform.
func HomeDir(goos string, getenv func(string) string, stat func(string) (fs.FileInfo, error)) string {
	if goos != "windows" {
		return getenv("HOME")
	}
	home, userProfile := getenv("HOME"), getenv("USERPROFILE")
	homeDrivePath := ""
	if drive, path := getenv("HOMEDRIVE"), getenv("HOMEPATH"); drive != "" && path != "" {
		homeDrivePath = drive + path
	}

	for _, p := range []string{home, homeDrivePath, userProfile} {
		if p == "" {
			continue
		}
		if _, err := stat(filepath.Join(p, ".kube", "config")); err == nil {
			return p
		}
	}

	firstSet, firstExisting := "", ""
	for _, p := range []string{home, userProfile, homeDrivePath} {
		if p == "" {
			continue
		}
		if firstSet == "" {
			firstSet = p
		}
		info, err := stat(p)
		if err != nil {
			continue
		}
		if firstExisting == "" {
			firstExisting = p
		}
		if info.IsDir() && info.Mode().Perm()&0o200 != 0 { // owner-writable, as in client-go
			return p
		}
	}
	if firstExisting != "" {
		return firstExisting
	}
	return firstSet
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
	cfg.Exposure = exposureOf(path, mode)

	if n := len(cfg.Clusters) + len(cfg.Users) + len(cfg.Contexts); n > MaxEntries {
		return nil, fmt.Errorf("%s: %w (%d > %d)", path, ErrTooManyEntries, n, MaxEntries)
	}

	r := &resolver{dir: filepath.Dir(path), cache: map[string]cachedFile{}}
	for i := range cfg.Clusters {
		c := &cfg.Clusters[i].Cluster
		c.CAPEM, c.CAErr = r.resolve(c.CertificateAuthorityData, c.CertificateAuthority)
	}
	for i := range cfg.Users {
		u := &cfg.Users[i].User
		u.ClientCertificatePEM, u.ClientCertificateErr = r.resolve(u.ClientCertificateData, u.ClientCertificate)
		if u.TokenFile != "" {
			u.TokenFileData, u.TokenFileExposure, u.TokenFileErr = r.tokenFile(u.TokenFile)
		}
		if u.ClientKey != "" {
			u.ClientKeyExposure, u.ClientKeyErr = r.statOnly(u.ClientKey)
		}
	}
	return cfg, nil
}

// readBounded reads a regular file of at most MaxFileSize bytes.
//
// The type is checked before opening: opening a FIFO without a writer blocks
// forever. It is checked again on the open file, so a swap between the two
// calls still cannot slip a non-regular file through.
func readBounded(path string) ([]byte, fs.FileMode, error) {
	if info, err := os.Stat(path); err != nil {
		return nil, 0, err
	} else if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s: %w", path, ErrNotRegular)
	}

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
		return nil, 0, fmt.Errorf("%s: %w", path, ErrNotRegular)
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

type cachedFile struct {
	data []byte
	mode fs.FileMode
	err  error
}

// resolver loads the files one kubeconfig references. Each file is read once.
// Two budgets of MaxReferencedBytes apply: used caps what is handed out
// (per reference), loaded caps what is read from disk and held in the cache.
type resolver struct {
	dir    string
	cache  map[string]cachedFile
	used   int
	loaded int
}

// read returns a referenced file, resolving a relative path against the
// kubeconfig's directory (kubectl's rule for certificates and token files).
func (r *resolver) read(file string) cachedFile {
	if isNetworkPath(runtime.GOOS, file) {
		return cachedFile{err: fmt.Errorf("%s: %w", file, ErrNetworkPath)}
	}
	file = r.abs(file)
	if c, ok := r.cache[file]; ok {
		return c
	}
	var c cachedFile
	if r.loaded >= MaxReferencedBytes {
		c.err = ErrReadBudget
	} else {
		c.data, c.mode, c.err = readBounded(file)
		// A rejected file still counts, so the bytes read from disk are
		// bounded too, not only the bytes kept.
		n := len(c.data)
		if r.loaded+n > MaxReferencedBytes {
			c = cachedFile{err: ErrReadBudget}
		}
		r.loaded += n
	}
	r.cache[file] = c
	return c
}

// spend charges n bytes against the budget.
func (r *resolver) spend(n int) error {
	if r.used+n > MaxReferencedBytes {
		return ErrReadBudget
	}
	r.used += n
	return nil
}

// resolve returns certificate bytes from inline base64 data or a file.
func (r *resolver) resolve(inlineB64, file string) ([]byte, error) {
	var data []byte
	switch {
	case inlineB64 != "":
		b, err := base64.StdEncoding.DecodeString(inlineB64)
		if err != nil {
			return nil, errors.New("inline certificate data is not valid base64")
		}
		data = b
	case file != "":
		c := r.read(file)
		if c.err != nil {
			return nil, c.err
		}
		data = c.data
	default:
		return nil, nil
	}
	if err := r.spend(len(data)); err != nil {
		return nil, err
	}
	return data, nil
}

// statOnly checks who can access a referenced file without opening it, so it
// neither reads secrets nor blocks on a FIFO.
func (r *resolver) statOnly(file string) (Exposure, error) {
	if isNetworkPath(runtime.GOOS, file) {
		return Exposure{}, fmt.Errorf("%s: %w", file, ErrNetworkPath)
	}
	path := r.abs(file)
	info, err := os.Stat(path)
	if err != nil {
		return Exposure{}, err
	}
	if !info.Mode().IsRegular() {
		return Exposure{}, fmt.Errorf("%s: %w", file, ErrNotRegular)
	}
	return exposureOf(path, info.Mode()), nil
}

// isNetworkPath reports whether a path from a kubeconfig would make Windows
// leave the machine or the file system: UNC shares (\\host\share, also
// spelled with forward slashes), \\?\ and \\.\ device paths, and \??\ NT
// paths. Merely stat'ing a UNC path makes Windows connect over SMB and may send
// the user's NTLM hash to that host, so a kubeconfig from someone else could
// steal credentials just by being audited. Elsewhere these are ordinary paths.
func isNetworkPath(goos, p string) bool {
	if goos != "windows" {
		return false
	}
	sep := func(i int) bool { return len(p) > i && (p[i] == '\\' || p[i] == '/') }
	return (sep(0) && sep(1)) || strings.HasPrefix(p, `\??\`)
}

// abs resolves a referenced path like kubectl: relative to the kubeconfig.
func (r *resolver) abs(file string) string {
	if filepath.IsAbs(file) {
		return file
	}
	return filepath.Join(r.dir, file)
}

// tokenFile returns a token file's content and who else can access it.
func (r *resolver) tokenFile(file string) ([]byte, Exposure, error) {
	c := r.read(file)
	if c.err != nil {
		return nil, Exposure{}, c.err
	}
	if len(c.data) > MaxTokenFileSize {
		return nil, Exposure{}, fmt.Errorf("token file: %w (%d bytes)", ErrTooLarge, MaxTokenFileSize)
	}
	if err := r.spend(len(c.data)); err != nil {
		return nil, Exposure{}, err
	}
	return c.data, exposureOf(r.abs(file), c.mode), nil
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
