<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg" />
    <img alt="cliswap: unified, crash-safe account switching for Claude Code and Antigravity" src="docs/assets/banner-dark.svg" width="840" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/atbe/cliswap/actions/workflows/ci.yml"><img src="https://github.com/atbe/cliswap/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/atbe/cliswap/releases"><img src="https://img.shields.io/github/v/release/atbe/cliswap?color=27272a&labelColor=18181b" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-27272a?labelColor=18181b" alt="MIT License" /></a>
  <a href="specs/SwitchProtocol.tla"><img src="https://img.shields.io/badge/TLA%2B-everystate%20verified-27272a?labelColor=18181b" alt="TLA+ Verified" /></a>
</p>

**`cliswap`** is a single-binary, zero-dependency Go CLI for safely managing and switching multiple accounts across **Claude Code (`claude`)** and **Antigravity (`agy`)**.

Atomic credential swaps, normalized remaining-quota visibility across providers, isolated parallel Claude sessions, and formally verified crash recovery. Zero external Go dependencies.

---

## Why `cliswap`?

Switching AI coding CLI accounts by copying files manually breaks fast: concurrent refreshes spend single-use OAuth refresh tokens, `invalid_grant` wipes can overwrite healthy backups, keyring/file split-brain leaves tools logged into the wrong profile, and raw file swaps wipe MCP OAuth tokens or project settings.

`cliswap` solves those failure modes from first principles:
- **Crash-safe, lock-ordered swaps**: Cooperates with Claude Code's native `proper-lockfile` lock triad, classifies outgoing live credentials before saving (blocking wiped or foreign overwrites), writes via `temp + fsync + rename`, and journals every live surface for automatic rollback.
- **Single-use refresh-token protection**: Writes a durable refresh intent before consuming a refresh token and reconciles rollback generations (`max(backupGen, journalGen)`) so recovery never reinstalls a spent grant.
- **Normalized quota & smart rotation**: Reports **% remaining** and reset countdowns uniformly across both providers (inverting Claude's `% used` at the boundary), caches results with short-lived leases and AIMD backoff, and rotates to the highest-headroom healthy account.
- **Preserves non-auth state**: Keeps `mcpOAuth`, `.claude.json` projects/MCP servers, and non-GCP `agy` settings intact on every switch.
- **Zero hardcoded OAuth secrets**: Discovers Antigravity OAuth client metadata from your local `agy` binary at runtime (with env overrides) and stores vault snapshots encrypted at rest (`AES-256-GCM`, `0700`/`0600`).

---

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/how-it-works-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/how-it-works-light.svg" />
    <img alt="How cliswap works: select or rotate an account, acquire ordered locks and classify outgoing credentials, then atomically sync live Claude Code or Antigravity state with rollback protection." src="docs/assets/how-it-works-dark.svg" width="880" />
  </picture>
</p>

---

## Install (30 seconds)

### One-line installer (macOS / Linux, SHA-256 verified)

```sh
curl -fsSL https://raw.githubusercontent.com/atbe/cliswap/main/install.sh | sh
```

### Or install with Homebrew

```sh
brew tap atbe/tap
brew install cliswap
```

### Or install with Go

```sh
go install github.com/atbe/cliswap@latest
```

---

## Quickstart

```sh
# 1. Initialize config, adopt currently logged-in claude & agy accounts, and run doctor
cliswap init

# 2. Check active accounts and normalized remaining quota
cliswap status
cliswap list

# 3. Switch interactively (TTY picker) or directly by alias, email, ID, or "-" (previous)
cliswap use
cliswap use claude work
cliswap use claude -

# 4. Refresh quota and rotate to the highest-headroom account
cliswap usage --refresh
cliswap rotate --provider agy --family gemini --dry-run

# 5. Run an isolated parallel Claude Code session on another account
cliswap run --provider claude personal -- -p "Review this diff"

# 6. Read-only health check (permissions, locks, journals, keyring/file sync)
cliswap doctor
```

---

## Command Summary

| Command | Description |
| --- | --- |
| `status` | Active accounts per provider, normalized quota bars, and warnings (`--provider`, `--json`, `--no-usage`) |
| `list` (`ls`) | Aligned account table with active marker, alias, plan/mode, 5h & weekly % left, reset timers, and status |
| `use` (`switch`) | Switch active account (`[provider] <alias\|email\|id\|->` or interactive TTY picker, `--dry-run`, `--sync-desktop`) |
| `add` | Adopt the currently logged-in `claude` or `agy` CLI account into the vault (`--provider`, `--alias`) |
| `login` | Run isolated login for a new account (`claude auth login` or `agy` consumer / `--gcp` PayGo) |
| `remove` (`rm`) | Remove a saved account from the vault (requires `-y`/`--yes` in non-TTY mode) |
| `alias` | Assign or update a short alias for an account (`cliswap alias [provider] <target> <alias>`) |
| `usage` | Show cached or live (`--refresh`) normalized remaining % and reset countdowns |
| `rotate` | Switch to the highest-headroom eligible account (`--provider`, `--family gemini\|3p`, `--min-remaining`, `--dry-run`) |
| `run` | Launch an isolated parallel Claude session via `CLAUDE_CONFIG_DIR` (`cliswap run claude <target> -- [args...]`) |
| `export` / `import` | Encrypted PBKDF2-SHA256 (600k) + AES-256-GCM archive (`--passphrase-file` / `--passphrase-stdin` / env; never argv) |
| `backup` / `restore` | List, create, or restore vault credential backups |
| `rebuild` | Reconstruct `registry.json` from authoritative vault snapshots (`--recover-journal` for crash recovery) |
| `init` / `config` | One-step onboarding and `config.json` inspection (`--init`, `--path`, `--dry-run`) |
| `doctor` | Strictly read-only audit of permissions, locks, journals, refresh intents, and provider storage health |
| `completion` | Dynamic `bash`, `zsh`, and `fish` completions including saved account aliases |
| `upgrade` / `verify` | SHA-256 verified self-update (with Homebrew Cellar guard) and binary checksum verification |

See [docs/cli.md](docs/cli.md) for the complete command, flag, environment variable, and troubleshooting reference.

---

## Security & Self-Healing Guarantees

- **Directory-anchored vault (`os.Root`)**: Vault reads use Go 1.24 `os.OpenRoot`, blocking symlink traversal out of `CLISWAP_HOME`. External live credential reads use `O_NOFOLLOW` and reject symlinks or special files.
- **Strict permissions & encryption**: Directories are `0700`; keys, snapshots, backups, and config files are `0600`. Vault snapshots encrypt at rest with AES-256-GCM (`cliswap-enc:v1:`) and fail closed if `encryption.key` is missing.
- **Zero secret leakage**: `LiveIdentity`, `--json` output, `doctor`, and redacted errors never emit OAuth access tokens, refresh tokens, or vault keys.
- **Portable encrypted exports**: `cliswap export` derives keys via Go 1.24 stdlib `crypto/pbkdf2` (HMAC-SHA256, 600,000 iterations) + AAD-bound AES-256-GCM. Passphrases are never accepted as CLI flags.
- **Provider isolation**: `agy` uses per-account isolated HTTP/TLS transports (no shared sockets or TLS tickets across Google accounts), never calls `onboardUser` passively, never modifies generic Gemini CLI files (`~/.gemini/oauth_creds.json`), and keeps background auto-polling off by default.

---

## Formal Verification (TLA+)

The switch, refresh-token consumption, crash-rollback, and stale-lock takeover protocol is modeled in [`specs/SwitchProtocol.tla`](specs/SwitchProtocol.tla) and exhaustively verified with [`everystate`](https://github.com/mattzcarey/everystate) in CI:

- **Fixed protocol (`SwitchProtocol.cfg`, deadlock check ON)**: Passes all 6 safety invariants (`MutualExclusion`, `NoSlotPoisoning`, `NoLostRefreshToken`, `LiveCredentialFresh`, `NoFreshLockStolen`, `NoUnjournaledSplitBrain`) across **71,439 generated / 24,424 distinct states** with 0 errors.
- **4 Buggy counterexample configs** (`ClassifyOutgoing=FALSE`, `SerializeRefresh=FALSE`, `JournalRollback=FALSE`, `SerializeStaleTakeover=FALSE`): Each fails deterministically with exit 12, proving every invariant catches real concurrency bugs.

Run locally:

```sh
task check   # fmt, golangci-lint, vet, race tests (>=70% cover), 4-target cross-compile, everystate TLA+
```

---

## Documentation

- [Documentation Index](docs/README.md)
- [CLI Reference & Troubleshooting](docs/cli.md)
- [Architecture & Switch Protocol](docs/architecture.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

---

## License

MIT. See [LICENSE](LICENSE).
