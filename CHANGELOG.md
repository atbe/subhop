# Changelog

All notable changes to `subhop` are documented here.

## Unreleased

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
