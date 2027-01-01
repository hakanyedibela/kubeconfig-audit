# Security Policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's private
[security advisory form](https://github.com/hakanyedibela/kubeconfig-audit/security/advisories/new) instead.

You can expect an acknowledgement within a few days. Fixes are released as a new patch version, and the
advisory is published once a fix is available.

## What counts as a vulnerability

kubeconfig-audit promises that it

1. never makes network connections (on Windows this includes never touching UNC or device paths found in a
   kubeconfig, which would make the OS connect to the host),
2. never executes commands from a kubeconfig (exec plugins are reported, not run),
3. never prints secret values (tokens, token file contents, passwords, proxy credentials, keys, certificate
   data, exec arguments or environment values) in any output or error message,
4. cannot be made to exhaust memory or inject terminal escape sequences through a crafted file.

Any way to break one of these is a vulnerability. So is a crafted kubeconfig that makes the tool report a
dangerous file as clean.

## Supported versions

Only the latest release receives fixes.
