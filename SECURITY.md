# Security Policy

## Threat Model & Guarantees

`subhop` manages local OAuth credentials and account state for `claude` (Claude Code) and `agy` (Antigravity CLI). Its core security and durability guarantees are:

- **Strict filesystem permissions**: Vault directories use `0700` and credential/key files use `0600`. Symlinks and non-regular files on target credential paths are rejected before reading or writing.
- **No secret leakage**: CLI output, `--json` responses, `doctor` diagnostics, and logs never print raw access tokens, refresh tokens, or vault keys.
- **Zero hardcoded OAuth client secrets**: `subhop` does not embed provider OAuth client secrets in source code.
- **Atomic & self-healing switches**: Credential swaps run under provider-compatible locks using temp + fsync + rename with pre-write rollback snapshots and post-write readback verification.
- **Optional encryption at rest**: Exported snapshots and local vault blobs support AES-256-GCM encryption.
- **SHA-256 release verification**: `install.sh`, `subhop upgrade` (`update`), and `subhop verify` verify release archives against official `checksums.txt`.
- **Pinned CI dependencies**: GitHub Actions workflows pin third-party actions by immutable commit SHA with minimal `permissions`.

## Verifying Your Installed Binary

```sh
subhop version --verbose
subhop verify
```

## Reporting a Vulnerability

Please report security issues privately using [GitHub Security Advisories](https://github.com/atbe/subhop/security/advisories/new) rather than opening a public issue. Include reproduction steps, OS/architecture, and `subhop version --verbose` output. Never include real OAuth tokens in reports.
