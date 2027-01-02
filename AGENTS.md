# subhop Contributor & Agent Instructions

`subhop` is a zero-dependency Go 1.24 single-binary CLI for safely managing and switching local accounts across Claude Code (`claude`), Antigravity (`agy`), OpenAI Codex (`codex`), and Grok CLI (`grok`).

## Architecture & Source Layout

- `main.go`: Thin entrypoint passing build version and `os.Args[1:]` into `internal/cli`.
- `internal/lock`: Cross-platform locking (Claude `proper-lockfile` mkdir triad with `.takeover` mutex, tool lock, `agy` session lock, strict lock ordering, never hold locks across network I/O).
- `internal/store`: Atomic temp+fsync+rename persistence, symlink/non-regular rejection, `0700`/`0600` permissions, optional AES-256-GCM vault encryption, snapshots, and rollback recovery.
- `internal/provider`: Provider abstraction, normalized quota model (remaining % + reset timestamps), and lease-based `usage-cache.json` with AIMD backoff.
- `internal/claude`: Claude Code credential/metadata adapter, outgoing credential classification, single-use refresh-token consume serialization, `CLAUDE_CONFIG_DIR` isolated `run`, and scratch-dir login.
- `internal/agy`: Antigravity credential/keyring/file sync adapter, per-account `installation_id` and `settings.json` `gcp` sync, runtime OAuth client discovery (no hardcoded secrets), local fast-path + isolated-TLS quota lookup, and Desktop guard.
- `internal/codex`: OpenAI Codex CLI (`CODEX_HOME/auth.json`) adapter, OAuth refresh with single-use serialization, ChatGPT usage fetch, API-key fallback, and isolated `run`.
- `internal/grok`: Grok CLI (`GROK_HOME/auth.json`) adapter, unified xAI OIDC + Cursor session snapshot preservation, direct Connect-RPC usage fetch with `grok usage --json` fallback, API-key fallback, and isolated `run`.
- `internal/mux`: Pure stdlib `rex` and `tmux` multiplexer integration for live `agy`, `codex`, and `grok` session discovery, pane classification, process argv flag preservation, strict UUID conversation extraction, and safe reload.
- `internal/cli`: Stdlib `flag` CLI commands, interactive TTY picker, JSON output, `NO_COLOR` support, `doctor`, `upgrade`, `verify`, and dynamic shell completions.
- `specs/`: `everystate` TLA+ formal specification (`SwitchProtocol.tla`, `SwitchProtocol.cfg`, `SwitchProtocolBuggy.cfg`).
- `docs/`: Architecture and user guides.

## Core Engineering Rules

- **Go stdlib only**: Keep `go.mod` free of external dependencies.
- **No secret exposure**: Never commit real tokens, OAuth client secrets, or personal emails; never print tokens in errors, logs, or JSON output.
- **Strict lock discipline**: Follow the documented lock acquisition order in `docs/architecture.md`; never hold filesystem locks during network I/O except where required by Claude's native active-token refresh protocol.
- **Atomic writes and preservation**: Always write via temp + fsync + rename, preserve non-auth fields (`mcpOAuth`, non-`oauthAccount` `.claude.json` keys, non-`gcp` `agy` settings), and reject symlinks on credential paths.
- **No em dashes in authored prose**: Prefer hyphens or colons in docs, help text, and comments.

## Verification

Run the full local gate before opening a PR or tagging a release:

```sh
task check
```

Individual checks:

- `task fmt-check` / `task fmt`: `gofmt -s` formatting
- `task lint`: `golangci-lint run ./...` (v2 config in `.golangci.yml`)
- `task vet`: `go vet ./...`
- `task cover`: `CGO_ENABLED=1 go test -race -count=1` with `>= 70%` statement coverage on `./internal/...`
- `task cross`: 4-target static cross-compile (`linux/darwin` x `amd64/arm64`)
- `task model`: `everystate` TLA+ verification (buggy config must exit 12; fixed config must pass)

## Instruction Files

- `AGENTS.md` is the source of truth. `CLAUDE.md` is a relative symlink to `AGENTS.md`.
