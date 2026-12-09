# Changelog

All notable changes to `subhop` are documented here.

## Unreleased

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
