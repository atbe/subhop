# Changelog

All notable changes to `subhop` are documented here.

## Unreleased

## v0.3.0

- Added OpenAI Codex (`codex`) provider (`internal/codex`) with ChatGPT OAuth and API-key mode support, `CODEX_HOME` and cross-OS keyring sync (macOS Keychain, Linux `secret-tool`, Windows CredMan), atomic journaled switching (`.journal-codex.json`), isolated per-account `subhop run codex`, isolated `subhop login --provider codex`, `wham/usage` quota polling with 180s freshness floor + 300ms stagger + strict HTTP 429 backoff, `doctor` checks, and `internal/mux` live `codex` pane reload (`subhop reload --provider codex`).
- Added pure deterministic account ranking (`internal/rank`) and `specs/BestSelection.tla` (+ 2 buggy counterexamples verified with `everystate`), powering `subhop best [provider]` and `subhop use [provider] --best` with `--strategy most-headroom|weekly-first|5h-first`, `--bucket`, `--min-pct`, `--dry-run`, `--reload`, and zero-churn `already_best: true` detection.
- Added `subhop statusline`: 0ms strictly cache-only (`UsageCache.Peek` + local `whoami` identity, zero network calls) status bar snippet supporting `--provider`, `--format compact|short|json`, `--warn-pct`, and `--no-color`.
- Added `subhop watch`: persistent alt-screen live quota dashboard refreshing strictly on `UsageCache` cadence (never busting 180s Claude/Codex floors, 60s Agy floor, or active HTTP 429 backoffs) with `j/k`, `Enter` in-place switch, `b` switch-to-best, `r` manual refresh, `R` inline pane reload, `Tab` provider filter, and immediate clean TTY restore on `q`/`Esc`/`SIGTERM`.
- Added non-blocking background `rex`/`tmux` live session badges (e.g. `2 agy panes (1 idle, 1 busy)`) and inline `R` pane reload hotkey across `subhop`, `subhop use`, and `subhop watch`, plus updated `bash`/`zsh`/`fish` completions.
- Added TLA+ trace-driven chaos conformance suite (`internal/chaos`, `task test:chaos`) replaying `SwitchProtocol`, `KeyringFallbackAndRecovery`, `ReloadHandoff`, and `LiveTokenReconcile` fault matrices against real providers and fake `secret-tool`/`rex`/`tmux` harnesses.
- Added SLSA build provenance (`actions/attest-build-provenance`), SPDX 2.3 SBOM generation and attestation (`packaging/sbom/generate-spdx.sh`), and automated Homebrew tap formula publishing (`atbe/homebrew-tap` `Formula/subhop.rb`) to `.github/workflows/release.yml`.

## v0.2.3

- Replaced spoofed `claude-code/2.1.0` `User-Agent` with honest `subhop/<version>` (`subhop/dev` fallback) across all Claude OAuth, profile, usage, and opt-in probe requests.
- Enforced active HTTP 429 server backoff windows in `UsageCache` even when `force=true` (`subhop usage --refresh` or TUI `r`), added a 6-minute `Post429MinInterval` floor after recent 429s, and added positive `[0%, +10%]` jitter to poll intervals to avoid lockstep polling.
- Staggered multi-account Claude usage fetches by `300ms` between consecutive live Claude requests (avoiding simultaneous IP bursts on `/api/oauth/usage`) while keeping Antigravity fetches concurrent.
- Added explicit `scope` to Claude `POST /v1/oauth/token` refresh requests (using the stored token scopes or Claude Code's 5 default scopes) and handled HTTP 429 `Retry-After` on token refresh cleanly without quarantining the slot.
- Hardened the strictly opt-in `fetchHaikuHeaderProbe` with honest `User-Agent`, Claude Code system prompt, and undated `claude-haiku-4-5` model ID.
- Added `claude.duplicate_lineage` check to `subhop doctor` (warning when two saved Claude slots share a refresh token fingerprint or `CLAUDE_CODE_OAUTH_TOKEN` is set in env) and documented Claude account safety practices in `README.md`.

## v0.2.2

- Fixed active Claude Code (and Antigravity) live-vs-vault token reconciliation: `subhop status`, `list`, `usage`, `doctor`, and `use` now reconcile verified fresher tokens rotated by native CLIs before refreshing, preventing false `invalid_grant` quarantine on healthy active accounts and automatically healing existing false quarantines.
- Fixed Claude Code refresh fault handling so pre-send network/DNS/cancellation errors (verified via `httptrace.ClientTrace`) clear `RefreshIntent` without quarantining the slot, and detached committed single-use refresh POSTs from interactive TUI cancellation.
- Fixed Antigravity OS keyring fallback and journal recovery across Linux, macOS, and Windows: timeout/locked-keychain/dead-socket/missing-logon-session errors now classify cleanly as `ErrKeyringUnavailable`, macOS `Delete` maps not-found to `ErrKeyringNotFound`, `RecoverJournal` no longer wedges on unavailable keyrings, and `auto` mode refuses silent file-only fallback when a readable keyring still holds another account (preventing keyring/file split-brain).
- Fixed post-`SaveRegistry` journal recovery in both `claude` and `agy` to roll forward instead of reverting live credentials when the target switch already committed, and added rollback on `SaveRegistry` failure in `claude`.
- Hardened `subhop reload` (`internal/mux`): active work spinners (`Generating...`/`Thinking...`) take precedence over casual `"rate limit"`/`"usage limit"` text in scrollback, Claude Code screens are explicitly excluded, `proc_darwin.go` now detects non-`agy` processes and `subhop run` sessions while preserving spaced flag values, `interruptBusyPane` returns an error on timeout, narrow-pane wrapped UUIDs are unwrapped, clean empty-session exits recover via `-c` without orphaning bare shells, unsent draft prompts and tmux copy-mode panes are skipped safely, wrapper/node/env-launched `agy` binaries are recognized, `ShellQuote` quotes leading `=` (zsh) and `%` (fish), and relaunch synchronizes with `.subhop.lock`.
- Added one-flow interactive `agy` reload UX: switching an `agy` account from the interactive TUI or `subhop use` now probes live idle/stalled `agy` panes and prompts `Reload N idle/stalled agy session(s) now? [Y/n]`, plus persisted `auto_reload` config (`SUBHOP_AUTO_RELOAD=1`).
- Made TUI `r` quota refresh asynchronous with generation guards (allowing `ForceRefresh` to supersede canceled claims without freezing `q`/`Esc`), and fixed multi-byte CSI escape sequence parsing (`PageUp`, `Shift+Arrow`, SGR mouse).
- Fixed `agy` OAuth client discovery on Homebrew Linux/macOS wrapper scripts (`KEY=VAL exec "/path/to/antigravity" "$@"`) by skipping leading shell env assignments and `exec` flags in `extractExecTarget`.
- Added `--provider <claude|agy>` (`-p`) filtering to `subhop export` and `subhop import` (with provider-scoped `--purge` and a clear warning whenever an archive includes single-use Claude refresh tokens), preventing accidental cross-machine Claude token cloning when syncing `agy` accounts.
- Fixed `agy` `FetchQuotaWithForce` on older `agy` binaries to surface remote errors (including HTTP 429 `Retry-After`) instead of masking them with CLI exit code 2, set `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1` in isolated `agy` logins, added macOS Keychain subprocess timeouts + isolated session Keychain sync in `claude`, fixed Darwin/Windows test compilation (`internal/agy/keyring_linux_test.go`), removed stray zsh syntax in bash completions, and fixed `install.sh` `--version` fallback pinning + mandatory checksum verification.
- Added 3 new formally verified `everystate` TLA+ protocol specifications (`specs/KeyringFallbackAndRecovery.tla`, `specs/ReloadHandoff.tla`, `specs/LiveTokenReconcile.tla`) plus 9 negative `Buggy*.cfg` counterexample checks in `Taskfile.yaml` and CI, alongside cross-OS `darwin`/`windows` `go vet` + test compilation gates.

## v0.2.1

- Added `subhop whoami` (aliases: `current`, `active`) for an instant (<10ms, zero network by default) summary of live active accounts per provider with drift detection, `--provider`, `--quota`, `--json`, and shell completions.
- Fixed Antigravity OAuth client runtime discovery on binaries with non-NUL-terminated `.rodata` string packing so expired `access_token`s silently refresh via Google OAuth, persist back to the vault snapshot atomically, retry once on `HTTP 401`, and never misreport discovery/network failures as `re-auth needed`.
- Added automatic fallback from `agy usage --json` to the remote quota API with auto-refresh when the local `agy` binary lacks the `usage` subcommand or exits non-zero.
- Fixed headless Linux `subhop use agy` when `secret-tool` is installed and `DBUS_SESSION_BUS_ADDRESS` is set without an active `org.freedesktop.secrets` service: now classifies as `ErrKeyringUnavailable` and falls back cleanly to file-only storage in `auto` mode.
- Fixed `subhop reload` pane process detection to recognize `antigravity` / `antigravity.exe` basenames (e.g. Homebrew Caskroom installs) alongside `agy`, normalizing the relaunch command to `agy` while preserving all startup flags.

## v0.2.0

- Added `subhop reload` and `subhop use --reload` (plus `switch --reload`) for automatic live `agy` session reload across `rex` and `tmux` (`--mux auto|rex|tmux`) using pure Go 1.24 stdlib.
- Exact conversation-ID resume with strict canonical UUID validation (rejecting non-UUID terminal output to prevent shell injection) and automatic continuation prompt (`--prompt` / `--no-prompt`).
- Preserves original `agy` startup flags (`--dangerously-skip-permissions`, `--mode`, `--model`, `--effort`, `--add-dir`, `--agent`, `--project`, `--sandbox`, `--remote-control`, `--settings`, etc.) with POSIX single-quoting while stripping only old resume/initial-prompt flags (`-c`, `--continue`, `-r`, `--resume`, `--conversation`, `-i`, `--prompt-interactive`, `-p`, `--print`, `--prompt`).
- Safe pane classification distinguishing `idle` (including quota-stalled `agy` panes), `busy`, `self` (`REX_BLOCK` / `TMUX_PANE`), and non-`agy` panes, with modal/toast dismissal and `--dry-run` preview showing preserved flags.
- Updated shell completions (`bash`, `zsh`, `fish`) and CLI documentation.

## v0.1.0 (Initial Release)

- Unified single-binary CLI for managing and switching Claude Code (`claude`) and Antigravity (`agy`) accounts.
- Crash-safe, formally verified (`everystate` TLA+) switch protocol with provider-compatible locking, outgoing credential classification, single-use refresh-token protection, pre-write snapshots, and automatic rollback.
- Unified quota/usage reporting (normalized remaining % and reset timestamps) with lease-cached polling, AIMD backoff, and quota-aware `rotate`.
- Isolated parallel Claude sessions via `subhop run` (`CLAUDE_CONFIG_DIR`) and isolated login flows (`claude auth login` / `agy`).
- Self-updating binary (`upgrade`/`update` with Homebrew Cellar guard), `verify`, `doctor`, `init`, `config`, encrypted `export`/`import`, `backup`/`restore`, and dynamic shell completions (`bash`, `zsh`, `fish`).
