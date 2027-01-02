<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/banner-light.svg" />
    <img alt="subhop: live-quota, crash-safe account switching for Claude Code, Antigravity, Codex, and Grok" src="docs/assets/banner-dark.svg" width="840" />
  </picture>
</p>

<p align="center">
  <a href="https://github.com/atbe/subhop/actions/workflows/ci.yml"><img src="https://github.com/atbe/subhop/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/atbe/subhop/releases"><img src="https://img.shields.io/github/v/release/atbe/subhop?color=27272a&labelColor=18181b" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-27272a?labelColor=18181b" alt="MIT License" /></a>
  <a href="specs/SwitchProtocol.tla"><img src="https://img.shields.io/badge/TLA%2B-everystate%20verified-27272a?labelColor=18181b" alt="TLA+ Verified" /></a>
</p>

<p align="center">
  <strong>Hop between Claude Code, Antigravity, OpenAI Codex, and Grok CLI accounts in one keypress.</strong><br/>
  Live remaining-quota bars, burn-rate pace cues, 0ms prompt statusline, TLA+ verified crash recovery, and zero Go dependencies.
</p>

<p align="center">
  <img src="docs/assets/demo.gif" width="840" alt="Interactive subhop terminal demo showing 3-provider live quota bars, fuzzy filter, live pane badges, and instant atomic switching" />
</p>

---

## Install

```sh
# Homebrew (macOS / Linux)
brew install atbe/tap/subhop

# SHA-256 verified release binary (macOS / Linux)
curl -fsSL https://raw.githubusercontent.com/atbe/subhop/main/install.sh | sh

# Or Go 1.24+
go install github.com/atbe/subhop@latest
```

Wire completions, short aliases (`shb`, `shw`, `shs`), and the 0ms cache-only prompt helper in one line:

```sh
eval "$(subhop shell-init zsh)"                               # completions only
eval "$(subhop shell-init zsh --with-aliases --with-prompt)"  # + shb/shw/shs + _subhop_statusline
eval "$(subhop shell-init bash --with-aliases --with-prompt)" # Bash
subhop shell-init fish --with-aliases --with-prompt | source  # Fish
```

Every tagged release publishes SHA-256 checksums, an SPDX 2.3 SBOM, and GitHub SLSA build provenance attestations (`gh attestation verify subhop_<ver>_<os>_<arch>.tar.gz --repo atbe/subhop`).

---

## Quickstart

```sh
# 1. Adopt active Claude Code, Antigravity, Codex, and Grok logins, warm quotas, and audit health
subhop init
subhop doctor --fix

# 2. Open the interactive 4-provider TUI (arrows, / filter, s sort, v view, b best, Enter switch)
subhop

# 3. Switch to the healthiest account in one command (or across every multi-account provider)
subhop best
subhop best --all --dry-run
subhop best agy --strategy priority-weekly-first --reload

# 4. Run an isolated parallel session directly on the best healthy slot
subhop run agy --best -- --help
subhop run claude work -- -p "Review this diff"

# 5. Monitor live quotas and panes in alt-screen, or embed a 0ms cache-only statusline
subhop watch
subhop statusline --format compact

# 6. Reload running agy/codex/grok multiplexer panes (rex/tmux) with conversation-ID preservation
subhop reload --session work --dry-run
```

Inside the interactive TUI (`subhop`, `subhop use`, or `subhop watch`):
- `↑` / `↓` (`j` / `k`), `PgUp` / `PgDn`, `Home` / `End` (`g` / `G`): move selection
- `/` : live fuzzy filter by alias, email, provider, or plan (`Esc` clears filter first)
- `s` : cycle sort order (`default` -> `headroom` -> `reset`, remembered in `config.json` as `tui_sort`; override with `SUBHOP_TUI_SORT`)
- `v` / `V` : cycle between 5 switchable layouts (`matrix` -> `table` -> `split` -> `cards` -> `classic`, remembered in `config.json` as `tui_layout`; override with `--layout` or `SUBHOP_LAYOUT`)
- `Tab` / `Shift+Tab` (or clicking a provider tab): switch active provider tab (remembered in `config.json` as `tui_tab`; view-only, never alters CLI commands or `--auto` failover; override with `--provider` or `SUBHOP_TUI_TAB`)
- `0` (or `subhop config reset-view`): reset remembered TUI view preferences back to defaults (`All` or `default_provider`, `sort:default`, `view:matrix`)
- `b` : switch the active tab/provider to its `--best` healthy account (non-blocking, `Ctrl+C` cancels immediately)
- `a` / `d` : set an alias or toggle `disabled` inline without leaving the TUI
- `r` : refresh live quotas asynchronously (strictly honoring active HTTP 429 backoffs)
- `R` : reload quota-stalled `rex`/`tmux` panes inline while showing live session badges (plus a tappable `[Reload]` pill when stalled panes exist)
- `?` : open the interactive Actions & Shortcuts overlay (tappable full-width action rows and shortcut legend)
- `Tab` (`←` / `→`): filter `All` / `Claude` / `Antigravity` / `Codex` / `Grok`; `1`-`9` jumps to a slot; `Enter` switches; `q` / `Esc` exits
- Mouse & touch (SGR 1006 / X10): click or tap top provider tabs, `[sort:...]`, `[view:...]`, account rows or 2-column bento cards (selects without accidental switching), scroll wheel to move selection, empty-state `[Clear filter]` / `[Show All]`, or keycap footer actions (`[↑]` `[↓]`, `Enter switch`, `b best`, `v view`, `/ filter`, `r refresh`, `? more`, `q quit` with press-and-release drag-off cancel); set `SUBHOP_NO_MOUSE=1` to disable mouse capture

---

## Built for real multi-account failure modes

Copying dotfiles by hand breaks as soon as two terminals run at once: single-use refresh tokens get spent twice, `invalid_grant` wipes overwrite healthy backups, keyring/file stores drift apart, and raw swaps clobber MCP OAuth tokens and project settings.

`subhop` treats account switching like a crash-recoverable transaction:
- **Lock-ordered atomic swaps**: Cooperates with Claude Code's native `proper-lockfile` lock triad, classifies outgoing credentials before saving (never overwriting a healthy backup with a wiped or foreign session), writes via `temp + fsync + rename`, and journals every live surface for automatic rollback.
- **Unified 4-provider quotas & pace**: Reports **% remaining** uniformly across Claude Code, Antigravity (Gemini + Claude/GPT `5h`/`7d`), OpenAI Codex (`5h`/`7d`), and Grok CLI (billing cycle), with exact local reset times (`resets in 2h 41m (Dec 8 18:10 PST)`) and burn-rate pace cues (`fast ~1h40m left`, `surplus`).
- **Automatic live adoption**: On first run (`status`, `list`, `usage`, `use`, `best`, `watch`, or `auto tick`), any provider with zero saved vault slots and an authenticated live CLI login is adopted automatically without a manual `subhop add`.
- **Single-use refresh protection**: Records a durable refresh intent before consuming a single-use grant and reconciles rollback generations (`max(backupGen, journalGen)`) so recovery never reinstalls a spent token.
- **Zero-restart Claude hot-swap & isolated parallel runs**: Commits `.credentials.json` first and `~/.claude.json` second with advancing mtime + `profileFetchedAt` so running `claude` sessions adopt switches automatically. `subhop run` isolates `claude` (`CLAUDE_CONFIG_DIR`), `agy` (`<DataDir>/sessions/agy-profiles/<id>/`), `codex` (`CODEX_HOME`), and `grok` (`GROK_HOME`), supporting `--best` slot selection and `--follow-active` handoff.
- **Encrypted vault, zero hardcoded secrets**: Encrypts snapshots at rest with `AES-256-GCM` (`subhop-enc:v1:`, `0700`/`0600`), anchors reads with Go 1.24 `os.Root` (`O_NOFOLLOW`), discovers Antigravity OAuth client metadata from the local `agy` binary at runtime, and isolates per-account HTTP/TLS transports.

---

## Claude Account Safety

- **Honest User-Agent**: Identifies as `subhop/<version>` on `/api/oauth/usage`, `/v1/oauth/token`, and `/api/oauth/profile` (never spoofing `claude-code/...`).
- **Rate-limit & freshness discipline**: Enforces a 180s freshness floor with positive jitter, AIMD backoff with a 6m post-429 floor, and strict `Retry-After` honoring that even `--refresh` / TUI `r` will never bypass.
- **Staggered multi-account fetches**: Spaces consecutive Claude usage requests by 300ms to avoid burst traffic.
- **Single-use refresh tokens (never share across machines)**: Authenticate each machine natively with `claude auth login` or `subhop login --provider claude`, and use `subhop export --provider agy` when syncing Antigravity accounts across machines. `subhop doctor` flags duplicate Claude refresh token lineage (`claude.duplicate_lineage`).
- **Never run `/logout` to add another account**: Running `/logout` revokes the active refresh token server-side. Use `subhop login --provider claude --alias <name>` instead.

---

## Commands

| Command | What it does |
| --- | --- |
| `subhop` | Interactive arrow-key TUI switcher on TTY (prints help on non-TTY) |
| `status` | Active accounts per provider with live quota bars, pace cues, and local reset times (`--no-usage`, `--json`) |
| `whoami` (`current`, `active`) | Instant (<10ms, zero network) summary of live active account per provider (`--provider`, `--quota`, `--json`) |
| `list` (`ls`) | Grouped account view across providers with quota headroom (`--provider`, `--no-usage`, `--json`) |
| `use` (`switch`) | Interactive TUI picker or direct swap (`[provider] <alias\|email\|id\|->`, `--best`, `--reload`, `--dry-run`, `--sync-desktop`) |
| `best` | Rank and switch to the best healthy account (`--all`, `--strategy most-headroom\|weekly-first\|5h-first\|priority-weekly-first`, `--bucket`, `--min-pct`, `--dry-run`, `--reload`) |
| `auto` | Automatic limit detection and failover with cooldown, hysteresis, rate cap, and optional user timer (`status`, `tick`, `run`, `on`, `off`, `install`, `uninstall`) |
| `statusline` | 0ms strictly cache-only status bar snippet (`--format compact\|short\|json`, `--warn-pct`, `--max-age`, `--no-color`) |
| `watch` | Persistent alt-screen live quota dashboard (`/`, `s`, `v`, `b`, `a`, `d`, `r`, `R`, `--layout`, `--auto`, live pane badges) |
| `reload` | Reload live `agy`, `codex`, or `grok` panes in `rex`/`tmux` with conversation-ID & startup-flag preservation (`--provider`, `--dry-run`, `--session`, `--prompt`, `--no-prompt`) |
| `run` | Launch an isolated parallel `claude`, `agy`, `codex`, or `grok` session (`--best`, `--follow-active`, `--cross-account-resume`, `--resume <id>`) |
| `add` / `login` | Adopt the live CLI account or run an isolated login (`--provider`, `--alias`, `--activate`) |
| `usage` / `rotate` | Inspect normalized remaining % (`--refresh`) or rotate via the shared ranking engine (`--family`, `--dry-run`) |
| `alias` / `disable` / `enable` / `priority` / `remove` | Manage aliases, disable/enable accounts for auto-selection, set priority tiers (`0`-`1000`), or remove vault slots |
| `export` / `import` | Encrypted PBKDF2-SHA256 (600k) + AES-256-GCM archive (`--provider`, `--passphrase-file` / `--passphrase-stdin` / env) |
| `backup` / `restore` / `rebuild` | Manage vault backups, reconstruct `registry.json`, or recover crash journals |
| `init` / `doctor` / `config` | One-step onboarding, health audit with `--fix [--dry-run]`, and `config get`/`set` |
| `shell-init` / `completion` | One-liner shell setup (`eval "$(subhop shell-init zsh --with-aliases --with-prompt)"`) or raw completions (`bash`, `zsh`, `fish`) |
| `upgrade` / `verify` / `version` | SHA-256 verified self-update (with Homebrew guard), binary verification, and build info |

See [docs/cli.md](docs/cli.md) for every flag, environment variable, and troubleshooting guide.

---

## Formally verified protocols (TLA+)

Six critical state machines are modeled in TLA+ under [`specs/`](specs/) and exhaustively verified with [`everystate`](https://github.com/mattzcarey/everystate) on every commit, paired with executable trace-driven chaos conformance tests under [`internal/chaos/`](internal/chaos/):

- **[`SwitchProtocol.tla`](specs/SwitchProtocol.tla)**: 6 safety invariants (`MutualExclusion`, `NoSlotPoisoning`, `NoLostRefreshToken`, `LiveCredentialFresh`, `NoFreshLockStolen`, `NoUnjournaledSplitBrain`) across **71,439 generated / 24,424 distinct states** + 4 buggy counterexamples.
- **[`KeyringFallbackAndRecovery.tla`](specs/KeyringFallbackAndRecovery.tla)**: OS keyring outage fallback, split-brain prevention, and non-wedging journal recovery across **3,930 generated / 996 distinct states** + 3 buggy counterexamples.
- **[`ReloadHandoff.tla`](specs/ReloadHandoff.tla)**: `rex`/`tmux` pane reload safety, flag preservation, shell-injection rejection, and orphaned-pane prevention across **5,428 generated / 3,582 distinct states** + 4 buggy counterexamples.
- **[`LiveTokenReconcile.tla`](specs/LiveTokenReconcile.tla)**: Single-use refresh-token live reconciliation and false-quarantine self-healing across **50 generated / 20 distinct states** + 2 buggy counterexamples.
- **[`BestSelection.tla`](specs/BestSelection.tla)**: Strategy optimality (including `priority-weekly-first`), quarantined/exhausted/errored hard safety filters, and zero-churn `already_best` invariant + buggy counterexamples.
- **[`AutoFailover.tla`](specs/AutoFailover.tla)**: Limit-triggered automatic failover, fail-closed active quota errors, cooldown, hysteresis (`MinPct` + `MinGainPct`), and rolling switch rate caps across **37,200 generated / 6,707 distinct states** + 4 buggy counterexamples.

```sh
task check   # fmt, golangci-lint, vet, chaos conformance, race tests (>=70% cover), cross-compile, everystate TLA+
task demo    # regenerate docs/assets/demo.gif against a synthetic 3-provider SUBHOP_HOME
```

---

## Documentation & License

- [Documentation Index](docs/README.md) · [CLI Reference](docs/cli.md) · [Architecture](docs/architecture.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)
- MIT License. See [LICENSE](LICENSE).
