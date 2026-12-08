# Changelog

All notable changes to `cliswap` are documented here.

## Unreleased

### v0.1.0 (Initial Release)

- Unified single-binary CLI for managing and switching Claude Code (`claude`) and Antigravity (`agy`) accounts.
- Crash-safe, formally verified (`everystate` TLA+) switch protocol with provider-compatible locking, outgoing credential classification, single-use refresh-token protection, pre-write snapshots, and automatic rollback.
- Unified quota/usage reporting (normalized remaining % and reset timestamps) with lease-cached polling, AIMD backoff, and quota-aware `rotate`.
- Isolated parallel Claude sessions via `cliswap run` (`CLAUDE_CONFIG_DIR`) and isolated login flows (`claude auth login` / `agy`).
- Self-updating binary (`upgrade`/`update` with Homebrew Cellar guard), `verify`, `doctor`, `init`, `config`, encrypted `export`/`import`, `backup`/`restore`, and dynamic shell completions (`bash`, `zsh`, `fish`).
