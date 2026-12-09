<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg" />
    <img alt="subhop: live-quota, crash-safe account switching for Claude Code and Antigravity" src="docs/assets/banner-dark.svg" width="840" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/atbe/subhop/actions/workflows/ci.yml"><img src="https://github.com/atbe/subhop/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/atbe/subhop/releases"><img src="https://img.shields.io/github/v/release/atbe/subhop?color=27272a&labelColor=18181b" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-27272a?labelColor=18181b" alt="MIT License" /></a>
  <a href="specs/SwitchProtocol.tla"><img src="https://img.shields.io/badge/TLA%2B-everystate%20verified-27272a?labelColor=18181b" alt="TLA+ Verified" /></a>
</p>

<p align="center">
  <strong>Hop between Claude Code, Antigravity, and OpenAI Codex accounts in one keypress.</strong><br/>
  Live remaining-quota bars, exact local reset times, TLA+ verified crash recovery, and zero Go dependencies.
</p>

<p align="center">
  <img src="docs/assets/demo.gif" width="840" alt="Interactive subhop terminal demo showing live quota bars, provider tabs, and instant atomic account switching" />
</p>

---

## Install

```sh
# macOS / Linux (SHA-256 verified release binary)
curl -fsSL https://raw.githubusercontent.com/atbe/subhop/main/install.sh | sh
```

Or install via Homebrew or Go 1.24+:

```sh
brew install atbe/tap/subhop
# or
go install github.com/atbe/subhop@latest
```

Every tagged release publishes SHA-256 checksums, an SPDX 2.3 SBOM, and GitHub SLSA build provenance attestations (`gh attestation verify subhop_<ver>_<os>_<arch>.tar.gz --repo atbe/subhop`).

---

## Start in 15 seconds

```sh
# 1. Adopt your active Claude Code and Antigravity logins, warm live quotas, and run doctor
subhop init

# 2. Open the interactive switcher (arrow keys, Tab filter, r refresh, Enter switch)
subhop

# 3. Or hop directly by alias, email, ID, or "-" (toggle previous)
subhop use claude personal
subhop use agy main --reload
subhop use claude -

# 4. Auto-rotate to the highest-headroom account when a bucket runs low
subhop rotate --provider agy --family gemini --dry-run

# 5. Run isolated sessions in parallel (Claude CLAUDE_CONFIG_DIR or Agy anti-clobber profile + handoff)
subhop run claude work -- -p "Review this diff"
subhop run agy -- --help

# 6. Log in to a new account and activate it immediately via commit-barrier switch
subhop login --provider claude --alias personal --activate
```

Inside the interactive TUI (`subhop`, `subhop use`, or `subhop watch`):
- `↑` / `↓` (or `j` / `k`) moves between accounts
- `Tab` (or `←` / `→`) filters `All` / `Claude` / `Antigravity` (plus any additional configured provider)
- `r` refreshes live quotas asynchronously in place (strictly honoring active HTTP 429 backoffs)
- `R` reloads idle/stalled `rex`/`tmux` panes inline while showing live session badges in the footer
- `b` (in `subhop watch`) switches the active provider to its `--best` healthy account in place
- `1`-`9` jumps straight to a slot
- `Enter` switches atomically (and for Antigravity, offers to reload idle/stalled `rex`/`tmux` panes inline, or reloads automatically with `auto_reload: true` / `SUBHOP_AUTO_RELOAD=1`), `q` / `Esc` exits cleanly

---

## Built for real multi-account failure modes

Copying dotfiles by hand breaks as soon as two terminals run at once: single-use refresh tokens get spent twice, `invalid_grant` wipes overwrite healthy backups, keyring/file stores drift apart, and raw swaps clobber MCP OAuth tokens and project settings.

`subhop` treats account switching like a crash-recoverable transaction:
- **Lock-ordered atomic swaps**: Cooperates with Claude Code's native `proper-lockfile` lock triad, classifies outgoing credentials before saving (never overwriting a healthy backup with a wiped or foreign session), writes via `temp + fsync + rename`, and journals every live surface for automatic rollback.
- **Live quota across both providers**: Reports **% remaining** uniformly (inverting Claude's `% used` at the boundary), shows both **Gemini** and **Claude/GPT (3p)** `5h` + `7d` buckets for Antigravity and `5h` + `7d` + model-scoped buckets for Claude, and prints both relative countdowns and exact local reset timestamps (`resets in 2h 41m (Dec 8 18:10 PST)`).
- **Single-use refresh protection**: Records a durable refresh intent before consuming a single-use grant and reconciles rollback generations (`max(backupGen, journalGen)`) so recovery never reinstalls a spent token.
- **Zero-restart Claude hot-swap & anti-clobber Agy sessions**: Commits `.credentials.json` first and `~/.claude.json` second with strictly advancing mtime + `profileFetchedAt` so running `claude` sessions adopt the new account automatically on their next check. For `agy`, `subhop run agy` isolates each account in `<DataDir>/sessions/agy-profiles/<id>/` (`AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`), preventing background token refreshes from clobbering another active account and supporting generation-aware `--follow-active` / `--resume` handoff.
- **Encrypted vault, zero hardcoded secrets**: Encrypts snapshots at rest with `AES-256-GCM` (`subhop-enc:v1:`, `0700`/`0600`), anchors reads with Go 1.24 `os.Root` (`O_NOFOLLOW`), discovers Antigravity OAuth client metadata from your local `agy` binary at runtime, and isolates per-account HTTP/TLS transports.

---

## Claude Account Safety

`subhop` follows conservative OAuth and rate-limit hygiene for Claude Code accounts:

- **Honest User-Agent**: Identifies itself transparently as `subhop/<version>` on `/api/oauth/usage`, `/v1/oauth/token`, `/api/oauth/profile`, and opt-in probes (never spoofing `claude-code/...`).
- **Rate-limit & freshness discipline**: Enforces a 180s freshness floor with positive jitter, AIMD backoff with a 6m post-429 floor, and strict server `Retry-After` honoring that even `--refresh` / TUI `r` will never bypass during an active HTTP 429 backoff window.
- **Staggered multi-account fetches**: Spaces consecutive Claude usage requests by 300ms so multi-account setups never burst `/api/oauth/usage` from one IP in the same millisecond.
- **Single-use refresh tokens (never share across machines)**: Anthropic refresh tokens are single-use and rotate on refresh; cloning a Claude slot onto another machine revokes the original host. Authenticate each machine natively with `claude auth login` or `subhop login --provider claude`, and use `subhop export --provider agy` when syncing Antigravity accounts across machines. `subhop doctor` flags duplicate Claude refresh token lineage (`claude.duplicate_lineage`).
- **Never run `/logout` to add another account**: Running `/logout` inside Claude Code revokes the active refresh token server-side. Use `subhop login --provider claude --alias <name>` to add additional accounts cleanly.

---

## Commands

| Command | What it does |
| --- | --- |
| `subhop` | Interactive arrow-key TUI dashboard & switcher on TTY (prints help on non-TTY) |
| `status` | Active accounts per provider with live quota bars and local reset timestamps (`--no-usage`, `--json`) |
| `whoami` (`current`, `active`) | Instant (<10ms, zero network) summary of live active account per provider (`--provider`, `--quota`, `--json`) |
| `list` (`ls`) | Grouped account view across providers with live quota headroom (`--provider`, `--no-usage`, `--json`) |
| `use` (`switch`) | Interactive TUI picker or direct swap (`[provider] <alias\|email\|id\|->`, `--best`, `--reload`, `--dry-run`, `--sync-desktop`) |
| `best` | Rank and switch to the best healthy account (`--strategy most-headroom\|weekly-first\|5h-first`, `--bucket`, `--min-pct`, `--dry-run`, `--reload`) |
| `statusline` | 0ms strictly cache-only status bar snippet (`--format compact\|short\|json`, `--warn-pct`, `--no-color`) |
| `watch` | Persistent alt-screen live quota dashboard with inline switch, `b` best, `r` refresh, `R` reload, and live pane badges |
| `reload` | Reload live `agy` or `codex` panes in `rex`/`tmux` with conversation-ID & startup-flag preservation (`--provider`, `--dry-run`, `--session`, `--prompt`, `--no-prompt`) |
| `add` | Adopt the currently logged-in `claude`, `agy`, or `codex` account into the vault (`--provider`, `--alias`) |
| `login` | Run isolated login for a new account (`--activate` commits & switches immediately) |
| `usage` | Show normalized remaining % and local reset times (`--refresh` to bypass cache floor) |
| `rotate` | Switch to the highest-headroom eligible account (`--provider`, `--family gemini\|3p`, `--dry-run`) |
| `run` | Launch an isolated parallel `claude`, `agy`, or `codex` session (`--follow-active`, `--cross-account-resume`, `--resume <id>`) |
| `alias` / `remove` (`rm`) | Manage aliases or remove saved vault slots (`--yes` required in non-TTY) |
| `export` / `import` | Encrypted PBKDF2-SHA256 (600k) + AES-256-GCM archive (`--provider claude\|agy\|codex`, `--passphrase-file` / `--passphrase-stdin` / env) |
| `backup` / `restore` / `rebuild` | Manage vault backups, reconstruct `registry.json`, or recover crash journals |
| `init` / `doctor` / `config` | One-step onboarding, read-only health audit, and `config.json` inspection |
| `completion` | Dynamic `bash`, `zsh`, and `fish` completions with live saved-account lookup |
| `upgrade` / `verify` / `version` | SHA-256 verified self-update (with Homebrew guard), binary verification, and build info |

See [docs/cli.md](docs/cli.md) for every flag, environment variable, and troubleshooting guide.

---

## Formally verified protocols (TLA+)

Five critical state machines are modeled in TLA+ under [`specs/`](specs/) and exhaustively verified with [`everystate`](https://github.com/mattzcarey/everystate) on every commit, paired with executable trace-driven chaos conformance tests under [`internal/chaos/`](internal/chaos/):

- **[`SwitchProtocol.tla`](specs/SwitchProtocol.tla)**: 6 safety invariants (`MutualExclusion`, `NoSlotPoisoning`, `NoLostRefreshToken`, `LiveCredentialFresh`, `NoFreshLockStolen`, `NoUnjournaledSplitBrain`) across **71,439 generated / 24,424 distinct states** + 4 buggy counterexamples.
- **[`KeyringFallbackAndRecovery.tla`](specs/KeyringFallbackAndRecovery.tla)**: OS keyring outage fallback, split-brain prevention, and non-wedging journal recovery across **3,930 generated / 996 distinct states** + 3 buggy counterexamples.
- **[`ReloadHandoff.tla`](specs/ReloadHandoff.tla)**: `rex`/`tmux` pane reload safety, flag preservation, shell-injection rejection, and orphaned-pane prevention across **5,428 generated / 3,582 distinct states** + 4 buggy counterexamples.
- **[`LiveTokenReconcile.tla`](specs/LiveTokenReconcile.tla)**: Single-use refresh-token live reconciliation and false-quarantine self-healing across **50 generated / 20 distinct states** + 2 buggy counterexamples.
- **[`BestSelection.tla`](specs/BestSelection.tla)**: Strategy optimality, quarantined/exhausted/errored hard safety filters, and zero-churn `already_best` invariant across **3,710 generated / 2,414 distinct states** + 2 buggy counterexamples.
- **15 Buggy counterexample configs total**: Each fails deterministically with exit 12, proving every invariant catches real races.

```sh
task check   # fmt, golangci-lint, vet, chaos conformance, race tests (>=70% cover), cross-compile, everystate TLA+
```

---

## Documentation & License

- [Documentation Index](docs/README.md) · [CLI Reference](docs/cli.md) · [Architecture](docs/architecture.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)
- MIT License. See [LICENSE](LICENSE).
