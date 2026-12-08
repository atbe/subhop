# Contributing to cliswap

Thanks for contributing to `cliswap`! This project stays **zero external Go dependencies** (Go 1.24 standard library only) and prioritizes credential safety, atomic state transitions, and crisp CLI ergonomics.

## Local Setup

1. Install Go 1.24+ (and optionally [Task](https://taskfile.dev), [golangci-lint](https://golangci-lint.run) v2, and [everystate](https://github.com/mattzcarey/everystate) via `bunx everystate`).
2. Run the full verification gate:

```sh
task check
```

Or without `task`:

```sh
gofmt -s -l .
go vet ./...
CGO_ENABLED=1 go test -race -count=1 -cover ./...
```

## Guidelines

- **Zero external Go dependencies**: Use the Go 1.24 standard library only.
- **Prove bug fixes**: Add a regression test. For locking, refresh-token consumption, rollback, or credential-ownership changes, update `specs/SwitchProtocol.tla` and verify with `task model`.
- **Keep coverage >= 70%**: `task cover` checks race-enabled statement coverage across `./internal/...`.
- **Never log or print secrets**: Never output raw OAuth access tokens, refresh tokens, API keys, or encryption keys in logs, errors, `--json` output, or test fixtures.
- **Preserve non-auth user state**: Never drop unrelated keys such as `mcpOAuth`, `.claude.json` project settings, or non-GCP `agy` settings.
- **Format & lint cleanly**: `task fmt-check` and `task lint` must pass with zero warnings.
