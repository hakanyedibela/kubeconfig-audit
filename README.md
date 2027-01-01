# kubeconfig-audit

[![ci](https://github.com/hakanyedibela/kubeconfig-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/hakanyedibela/kubeconfig-audit/actions/workflows/ci.yml)

**An offline security auditor for kubeconfig files.**

Your `~/.kube/config` is a bag of credentials: client certificates, private keys, bearer tokens, sometimes
passwords, plus commands kubectl will run on your behalf. It quietly accumulates stale, over-privileged and
insecure entries. `kubeconfig-audit` reads it and tells you what's risky, without ever sending anything
anywhere.

```console
$ kubeconfig-audit examples/insecure-kubeconfig.yaml
examples/insecure-kubeconfig.yaml
  CRITICAL  KCA021  cluster staging    traffic goes through proxy proxy.example.com:3128 with TLS verification disabled
  CRITICAL  KCA001  user prod-admin    client certificate "kubernetes-admin" is in group system:masters (unrevocable cluster-admin)
  HIGH      KCA006  cluster staging    insecure-skip-tls-verify is true
  HIGH      KCA020  cluster staging    proxy URL for proxy.example.com:3128 embeds credentials
  HIGH      KCA007  cluster legacy     server 10.0.0.5:8080 uses plain HTTP
  HIGH      KCA008  user legacy-admin  basic-auth password for username "admin" is stored in the file
  HIGH      KCA009  user deploy-sa     bearer token is a JWT without an exp claim
  HIGH      KCA009  user build-sa      token file holds a JWT without an exp claim
  MEDIUM    KCA016  file               mode is 0644; group or others can access it
  MEDIUM    KCA003  user ci-bot        client certificate expires in 11 days (2027-01-12)
  MEDIUM    KCA023  user ci-bot        client key file mode is 0644; group or others can access it
  MEDIUM    KCA019  user build-sa      token file mode is 0644; group or others can access it
  MEDIUM    KCA014  context eks        cluster "eks-prod" is not defined
  INFO      KCA022  cluster staging    traffic goes through http proxy proxy.example.com:3128
  INFO      KCA012  user eks-user      runs "aws" (4 args, 0 env vars) to obtain credentials

15 findings: 2 critical, 6 high, 5 medium, 2 info
```

(Date-based findings depend on when you run it; the example's certificates were generated on 2026-12-31.
KCA016, KCA019 and KCA023 depend on your umask: git checks files out as 0644 by default. On Windows they
depend on the folder's access list instead.)

## Security model

A tool that reads your credentials has to be trustworthy itself:

- **Fully offline.** No network access of any kind. It never contacts a cluster. On Windows, certificate,
  token and key paths in a kubeconfig that point to a network share (`\\host\share\...`) or a device are
  never touched, not even checked for existence: that alone would make Windows connect to the host and
  could send it your NTLM password hash. They are reported as KCA017 instead.
- **Never executes anything.** `exec` credential plugins are reported, never run. Auditing a kubeconfig you
  received from someone else can't run their code.
- **Never prints secrets.** Tokens (inline or from a token file), passwords, proxy credentials, keys,
  certificate data, exec arguments and environment values never appear in any output format or error message. Parse errors are reduced to a line number, because YAML
  libraries quote the offending value. Regression tests enforce this.
- **Hostile input is bounded.** Files are capped at 10 MiB and must be regular files (no devices or FIFOs).
  Private key files referenced by `client-key` are never opened, only their permissions checked.
  Referenced certificate and token files are read once each, token files are capped at 64 KiB, and both the
  data read from disk and the data audited per kubeconfig are capped, as is the number of entries. Control and Unicode format characters (e.g. right-to-left overrides) are
  stripped from names in every output format, so a crafted name can't inject terminal escape sequences or
  disguise itself.
- **Small supply chain.** Two dependencies (`go.yaml.in/yaml/v3`, and `golang.org/x/sys` for reading
  access lists, in the Windows build only), static binaries, and release checksums
  signed with Sigstore cosign.

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## Rules

| ID     | Severity | Finding |
|--------|----------|---------|
| KCA001 | critical | Client certificate in `system:masters`: bypasses RBAC and can't be revoked without rotating the cluster CA |
| KCA002 | high     | Client certificate has expired |
| KCA003 | medium   | Client certificate expires within `--warn-days` (default 30) |
| KCA004 | low      | Client certificate valid for more than 397 days |
| KCA005 | high     | Cluster CA certificate has expired |
| KCA006 | high     | `insecure-skip-tls-verify: true` |
| KCA007 | high     | API server URL uses plain `http://` |
| KCA008 | high     | Basic-auth password stored in the file |
| KCA009 | high     | Bearer token (inline or in a `tokenFile`) is a JWT without `exp` (never expires, e.g. legacy service-account tokens) |
| KCA010 | medium   | Static bearer token stored in the file |
| KCA011 | medium   | Client private key embedded (`client-key-data`) |
| KCA012 | info     | `exec` plugin: shows which program kubectl would run |
| KCA013 | low      | Legacy `auth-provider` (removed from kubectl) |
| KCA014 | medium   | Context references a cluster or user that doesn't exist |
| KCA015 | low      | `current-context` doesn't exist |
| KCA016 | medium   | File is readable or writable by group/others (Windows: by anyone in its access list but you, the owner, SYSTEM and Administrators) |
| KCA017 | medium   | A referenced certificate or token file couldn't be read or parsed, so that entry wasn't audited |
| KCA018 | low      | Server or `proxy-url` can't be used: unparseable, or a proxy scheme other than `http`, `https`, `socks5` (a malformed `http://` server URL still counts as KCA007) |
| KCA019 | medium   | `tokenFile` is readable or writable by group/others (Windows: access list, as for KCA016) |
| KCA020 | high     | `proxy-url` contains a user name or password |
| KCA021 | critical | `proxy-url` together with `insecure-skip-tls-verify`: the proxy operator can read and change all API traffic |
| KCA022 | info     | `proxy-url` is set: shows which proxy sees your connections |
| KCA023 | medium   | `client-key` file is readable or writable by group/others (Windows: access list, as for KCA016; the key is never opened, only its permissions checked) |

Every finding comes with a remediation hint (shown in SARIF/GitHub code scanning). JWTs are only decoded to
look for `exp`, never verified and never printed. On Windows, access-list "deny" entries are ignored, so a
file can be reported that deny entries would in fact protect (over-reporting, never under-reporting), and
groups other than well-known ones are shown as SIDs: resolving names can contact a domain controller.
Certificate and token file paths in a kubeconfig are resolved like kubectl does (relative to the kubeconfig's directory, absolute paths anywhere). A `tokenFile` itself is
not a finding: unlike an inline token, it is the recommended way to reference a refreshed token. A plain
`http://` proxy is not a finding either: kubectl tunnels TLS through it, so it can't read API traffic.

> **Auditing a kubeconfig from someone else?** Use `--fail-on info`. At the CLI default (`high`), an `exec`
> plugin (KCA012) passes, because on your own machine `aws eks get-token` and friends are normal. In a file
> you didn't write, that same entry is a command that runs on your machine the moment you use the context.

## Install

```bash
go install github.com/hakanyedibela/kubeconfig-audit/cmd/kubeconfig-audit@latest
```

Prebuilt, signed binaries will be on the [releases](https://github.com/hakanyedibela/kubeconfig-audit/releases)
page from the first tagged release on.

**As a kubectl plugin:** put the binary on your `PATH` as `kubectl-audit_kubeconfig`:

```console
$ cp "$(go env GOPATH)/bin/kubeconfig-audit" /usr/local/bin/kubectl-audit_kubeconfig
$ kubectl audit-kubeconfig
```

## Usage

```
Usage: kubeconfig-audit [flags] [kubeconfig ...]

Audits kubeconfig files offline. Without arguments it reads $KUBECONFIG or ~/.kube/config.

  -fail-on string
    	exit 1 if a finding is at least this severe: info, low, medium, high, critical or none (default "high")
  -format string
    	output format: table, json or sarif (default "table")
  -version
    	print version and exit
  -warn-days int
    	warn about certificates expiring within this many days (default 30)
```

Without arguments it audits what kubectl would load: every file in `$KUBECONFIG`, or `~/.kube/config`. On
Windows, the home folder is found like kubectl finds it (`HOME`, then `HOMEDRIVE`+`HOMEPATH`, then
`USERPROFILE`, preferring the one that holds `.kube\config`).
Files are checked together, so a context in one file may reference a user defined in another, exactly as
kubectl merges them.

| Exit code | Meaning |
|-----------|---------|
| 0 | No finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Usage error, or a file couldn't be read or parsed (fails closed: an unreadable file never looks clean) |

### JSON

```console
$ kubeconfig-audit --format json examples/insecure-kubeconfig.yaml | jq '.summary'
{
  "critical": 2,
  "high": 6,
  "info": 2,
  "low": 0,
  "medium": 5
}
```

### In CI (GitHub Actions)

Kubeconfigs committed to repositories (for tests, demos or tooling) are a classic leak. The action builds the
tool from source at the ref you pin, and defaults to `fail-on: medium`, because any credential committed to a
repository (token, embedded key) is a problem:

```yaml
- uses: hakanyedibela/kubeconfig-audit@<commit-sha>
  with:
    files: deploy/kubeconfig.yaml
```

File names are passed after `--`, so a file named like a flag (`--fail-on=none`) can't change the result.

With `format: sarif` and `output: results.sarif`, upload the file with `github/codeql-action/upload-sarif`
and findings show up in the repository's **Security → Code scanning** tab, ranked by severity.

### pre-commit

```yaml
repos:
  - repo: https://github.com/hakanyedibela/kubeconfig-audit
    rev: <tag>
    hooks:
      - id: kubeconfig-audit
```

## Verifying releases

From the first tagged release on, the release workflow signs `checksums.txt` keylessly with
[cosign](https://github.com/sigstore/cosign). To verify a download:

```bash
cosign verify-blob checksums.txt \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/hakanyedibela/kubeconfig-audit/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt
```

## Development

```bash
make check     # gofmt, go vet, staticcheck, tests with -race, govulncheck
make demo      # build and audit the insecure example
git config core.hooksPath .githooks   # gitleaks on every commit
```

Test certificates are generated at test time; no key material is committed. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Non-goals

Contacting clusters (e.g. to check what a token can actually do), running exec plugins, or rewriting your
kubeconfig. Those need credentials or code execution, which would break the security model above.

## License

[MIT](LICENSE)
