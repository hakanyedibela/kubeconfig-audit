# Contributing

Thanks for your interest! Bug reports, rule ideas and pull requests are welcome.

## Ground rules

- The [security model](README.md#security-model) is not negotiable: no network access, no executing
  anything from a kubeconfig, no secret values in output. A rule that needs any of these doesn't fit here.
- Keep dependencies at a minimum; justify any new one in the pull request.
- Never commit real kubeconfigs, keys or tokens. Generate certificates in tests (see `certPEM` in
  `internal/audit/audit_test.go`) and use obviously fake token values.

## Adding a rule

1. Add the metadata to `Rules` in `internal/audit/rules.go` (next free `KCA` number, severity, title,
   remediation).
2. Implement the check in `internal/audit/checks.go` or `certs.go`. Messages describe *what* is stored,
   never the value.
3. Add table-driven tests: one case that triggers the rule, one that must not.
4. Add the rule to the table in `README.md`. A test fails if you forget.

## Before opening a pull request

```bash
git config core.hooksPath .githooks   # gitleaks pre-commit hook
make check
```

Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.
