# CLI Reference & Troubleshooting

Complete command, flag, environment variable, and troubleshooting guide for `subhop`.

---

## Global Flags

Global flags can be placed before the subcommand (and `--json`, `--no-color`, `--color` are also accepted after subcommand arguments):

| Flag | Description |
| --- | --- |
| `--json` | Emit structured JSON output suitable for scripts and tooling |
| `--no-color` | Disable ANSI colors (also enabled automatically when `NO_COLOR` is set) |
| `--color` | Force ANSI colors even when stdout is not a TTY |
| `-q`, `--quiet` | Suppress non-essential status lines |
| `-v`, `--version` | Print `subhop` version |
| `-h`, `--help` | Show CLI usage and examples |

---

## Account Commands

### `subhop status`

Show the active account per provider, normalized remaining quota headroom, 5h/weekly windows, and any health warnings (pending crash journal, wiped live token, keyring/file drift).

```sh
subhop status
subhop status --provider claude
subhop status --no-usage --json
```

Flags: `--provider <claude|agy>`, `--no-usage`, `--json`, `--no-color`, `--color`.

### `subhop whoami` (`current`, `active`)

Instant (<10ms, zero network calls by default) summary of the currently active live account for each provider, inspecting live credentials directly on disk/keyring and flagging any drift against `registry.json`.

```sh
subhop whoami
subhop current --provider agy
subhop active --quota --json
```

Flags: `--provider <claude|agy>`, `--quota`, `--json`, `--no-color`, `--color`.

### `subhop list` (`ls`)

List all saved accounts with active marker (`*`), 1-based slot number, provider, alias, email/ID, plan/auth mode, 5h & weekly remaining %, reset countdowns, and account status (`ok`, `quarantined`, `disabled`, `stale`).

```sh
subhop list
subhop ls --provider agy --json
```

Flags: `--provider <claude|agy>`, `--no-usage`, `--json`, `--no-color`, `--color`.

### `subhop whoami` (`current`, `active`)

Instant (<10ms, zero network calls by default) summary of the currently active live account for each provider, inspecting live credentials directly on disk/keyring and flagging any drift against `registry.json`.

```sh
subhop whoami
subhop current --provider agy
subhop active --quota --json
```

Flags: `--provider <claude|agy>`, `--quota`, `--json`, `--no-color`, `--color`.

### `subhop use` (`switch`)

Switch the active account for a provider. Targets resolve by exact ID, alias, email, 1-based slot number, unambiguous prefix, or `-` (toggle to the previous account). Switching to the already-active account is an idempotent no-op returning exit `0`.

When run on an interactive terminal without a target, `subhop use` (or bare `subhop`) opens an instant raw-mode arrow-key TUI showing live color-coded quota bars, relative countdowns, and exact local reset timestamps.

For `claude`, `subhop use` writes `.credentials.json` first and `~/.claude.json` second with strictly advancing mtime and bumped `profileFetchedAt` so already-running `claude` sessions adopt the new account automatically without restart (unless `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY`, or a non-first-party `ANTHROPIC_BASE_URL` overrides disk credentials, which `subhop doctor` flags).

For `agy`, `subhop use` updates the active account for all new `agy` launches. Pass `--reload` (or run `subhop reload`) to restart already-running `agy` panes in `rex` or `tmux` with exact conversation-ID resume, original CLI flags preserved, and an automatic continuation prompt.

```sh
subhop use                                # interactive TTY picker
subhop use claude work                    # switch by provider + alias
subhop use agy main --reload              # switch and live-reload idle agy panes
subhop use personal@example.com           # unambiguous email across providers
subhop use claude -                       # toggle back to previous Claude account
subhop use agy paygo --dry-run            # preview without writing live files
subhop use agy main --sync-desktop --close-desktop --relaunch
```

Flags:
- `--provider <claude|agy|codex>`: disambiguate target provider
- `--best`: automatically select and switch to the best healthy account (supports `--strategy`, `--bucket`, `--min-pct`, `--dry-run`, `--reload`)
- `--strategy <most-headroom|weekly-first|5h-first>`: ranking strategy when `--best` is set
- `--bucket <name>`: optional quota bucket filter when `--best` is set (`gemini`, `claude`, `fable`, `claude/gpt`, `codex`)
- `--min-pct <pct>`: minimum remaining % threshold when `--best` is set (default `5`)
- `--dry-run`: preview without mutating live credentials (also previews `--reload` without sending terminal input)
- `--force`: quarantine unrecognized/corrupt live credentials into `backups/foreign-*.enc` and proceed (when combined with `--reload`, also interrupts busy `agy` panes)
- `--sync-desktop`: (`agy`) also sync Antigravity Desktop profile state
- `--close-desktop`: (`agy`) stop running Desktop / `agy --hub` before syncing
- `--relaunch`: (`agy`) relaunch Desktop after syncing
- `--reload`: (`agy`) reload running `agy` multiplexer panes (`rex`/`tmux`) after switching
- `--mux <auto|rex|tmux>`: multiplexer backend for `--reload` (default `auto`)
- `--session <name>`: restrict `--reload` to one multiplexer session
- `--pane <id>` / `--block <id>`: restrict `--reload` to specific pane/block IDs (repeatable)
- `--all`: with `--reload`, also interrupt and reload busy panes
- `--include-self`: with `--reload`, include caller's own block/pane if running `agy`
- `--prompt <text>` / `--no-prompt`: customize or disable the post-resume continuation prompt
- `--timeout <duration>`: per-pane reload timeout override
- `--json`: structured JSON result

### `subhop best`

Select and switch to the best healthy account for a provider using `internal/rank` (backed by `specs/BestSelection.tla`). Skips disabled, quarantined, unauthenticated/errored (when healthy candidates exist), and exhausted (`<= --min-pct`, default `5%`) accounts with deterministic tie-breaking (`headroom -> reset -> active -> email`).

If the top account is already active, `subhop best` exits `0` with `already_best: true` without touching live credentials. Quota reads strictly reuse `UsageCache` (never triggering extra Claude bursts or bypassing active HTTP 429 backoffs).

```sh
subhop best agy                                      # switch to highest-headroom healthy agy account
subhop best agy --strategy weekly-first --dry-run    # preview soonest expiring weekly quota above 5%
subhop best claude --bucket fable --min-pct 10       # rank by Fable bucket headroom above 10%
subhop best --dry-run                                # preview ranked best per provider
subhop use agy --best --reload                       # equivalent flag on use, with live pane reload
```

Flags:
- `--provider <claude|agy|codex>`: target provider (or positional `[provider]`)
- `--strategy <most-headroom|weekly-first|5h-first>`: ranking strategy (default `most-headroom`)
- `--bucket <name>`: case-insensitive bucket filter (`gemini`, `claude`, `fable`, `claude/gpt`, `codex`)
- `--min-pct <pct>`: skip accounts at or below this remaining % (default `5`)
- `--dry-run`: print ranked candidates per provider without switching
- `--reload` (plus `--mux`, `--session`, `--pane`, `--block`, `--all`, `--force`, `--include-self`, `--prompt`, `--no-prompt`, `--timeout`): reload live multiplexer panes after switching
- `--json`, `--no-color`, `--color`

### `subhop statusline`

0ms strictly cache-only status bar output for shell prompts, `tmux`, and `rex`. Performs zero network calls and never mutates `UsageCache` leases (reads only `UsageCache.Peek` + local live identity).

```sh
subhop statusline                        # compact: agy:main 87% (46m) | claude:work 100%
subhop statusline --format short         # ultra-compact: agy:87% | claude:100%
subhop statusline --provider agy --warn-pct 20 --no-color
subhop statusline --json
```

Flags:
- `--provider <agy|claude|codex>`: filter to a single provider
- `--format <compact|short|json>`: output format (default `compact`)
- `--warn-pct <pct>`: warn threshold (default `15`; marks `<= warn-pct` in red with `!`)
- `--json`, `--no-color`, `--color`

### `subhop watch`

Persistent alt-screen live quota dashboard refreshing strictly on `UsageCache` cadence (never busting the 180s Claude floor, 60s Agy floor, or active HTTP 429 backoffs). Displays non-blocking background `rex`/`tmux` live session badges (e.g. `2 agy panes (1 idle, 1 busy)`).

```sh
subhop watch
subhop watch --provider agy --interval 5s
```

Keys:
- `↑` / `↓` (`j` / `k`): move selection
- `Enter`: switch to highlighted account in-place
- `b`: switch active tab/highlighted provider to its `--best` account in-place
- `r`: manual quota refresh (still honoring active HTTP 429 backoffs)
- `R`: reload idle/stalled `agy` panes inline without leaving the TUI
- `Tab` / `Shift+Tab` (`←` / `→`): cycle provider filter
- `1`-`9`: jump to slot
- `q` / `Esc` / `Ctrl+C`: quit cleanly and restore terminal state

### `subhop reload`

Reload running `agy` TUI panes in `rex` or `tmux` so they pick up newly switched credentials without losing conversation context or startup flags (`--dangerously-skip-permissions`, `--mode`, `--model`, `--effort`, `--add-dir`, `--agent`, `--project`, `--sandbox`, `--remote-control`, `--settings`, etc.).

Before exiting each pane, `subhop reload`:
1. Classifies panes as `idle` (including quota-stalled panes), `busy`, `self` (`REX_BLOCK` / `TMUX_PANE`), or `other` (non-`agy` shells, always ignored).
2. Captures the live `agy` process argv (via `/proc/<pid>/cmdline` on Linux or `ps` on macOS) and strips only old resume/initial-prompt flags (`-c`, `--continue`, `-r`, `--resume`, `--conversation`, `-i`, `--prompt-interactive`, `-p`, `--print`, `--prompt`).
3. Dismisses open modals (`Escape`), sends `/exit`, waits for shell return, and extracts the exact conversation UUID using a strict canonical UUID regex (rejecting any non-UUID text to prevent shell injection).
4. Relaunches `agy <preserved-flags> --conversation=<uuid>` in the same pane (preserving cwd and environment), waits for `agy`'s prompt, dismisses any startup toast, and sends the continuation prompt.

Note: `claude` adopts credential switches natively without restart (`subhop reload --provider claude` exits `0` with an informational note).

```sh
subhop reload --dry-run                   # preview detected agy panes and preserved flags
subhop reload --session work              # reload idle & quota-stalled agy panes in session "work"
subhop reload --block 01a25828 --force    # interrupt and reload a specific busy block
subhop reload --no-prompt                 # resume without sending a continuation prompt
subhop reload --prompt "resume task"      # custom continuation prompt
```

Flags:
- `--provider <agy|claude>`: target provider (default `agy`)
- `--mux <auto|rex|tmux>`: terminal multiplexer backend (default `auto`)
- `--session <name>`: restrict to one multiplexer session
- `--pane <id>` / `--block <id>`: target specific pane/block IDs (repeatable)
- `--all` / `--force`: also interrupt and reload busy panes
- `--include-self`: include caller's own block/pane if running `agy`
- `--prompt <text>`: continuation prompt (default `"this session was restarted, please continue where you left off"`)
- `--no-prompt`: skip sending a continuation prompt after resume
- `--dry-run`: discover, classify, and preview relaunch commands without sending input
- `--timeout <duration>`: per-pane timeout override (e.g. `30s`)
- `--json`, `--no-color`, `--color`

### `subhop add`

Adopt the currently logged-in `claude` or `agy` CLI session into the encrypted vault without re-authenticating.

```sh
subhop add --provider claude --alias work
subhop add --provider agy --alias main --json
```

Flags: `--provider <claude|agy>`, `--alias <name>`, `--json`.

### `subhop login`

Authenticate a new account in an isolated environment and store it in the vault.

```sh
subhop login --provider claude --alias personal
subhop login --provider agy --alias consumer --method native
subhop login --provider agy --gcp --project my-gcp-proj --region us --alias paygo
```

Flags:
- `--provider <claude|agy>`
- `--alias <name>`
- `--method <native|oauth>`: `native` (default) or PKCE `oauth`
- `--gcp`, `--project <id>`, `--region <global|us|eu>`: (`agy`) GCP PayGo profile options
- `--no-browser`: print auth URL instead of opening browser
- `--activate`: immediately activate the newly logged-in account through `Switch` (running commit-barrier hot-swap and incrementing `ActivationGen`)
- `--json`

### `subhop remove` (`rm`)

Delete a saved account's vault snapshot, sidecars, and registry record. Does not revoke remote OAuth sessions.

```sh
subhop remove claude old-acct --yes
subhop rm agy paygo -y --json
```

Flags: `--provider <claude|agy>`, `-y`/`--yes` (required in non-TTY mode), `--json`.

### `subhop alias`

Assign or update a short alias for an existing account (alphanumeric, `-`, `_`; `-` alone is reserved for previous-account switching).

```sh
subhop alias claude work@example.com work
subhop alias agy acct_1a2b3c4d5e main
```

Flags: `--provider <claude|agy>`, `--json`.

### `subhop run`

Launch an isolated session for `claude` or `agy`, forwarding all arguments after `--` and returning the child exit code:

- **Claude Code (`claude`)**: uses a dedicated `CLAUDE_CONFIG_DIR` under `<DataDir>/sessions/claude/<id>/` while preserving your global active login.
- **Antigravity (`agy`)**: uses an isolated per-account profile home under `<DataDir>/sessions/agy-profiles/<id>/` with `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`, syncing refreshed tokens back strictly to the owning account's vault slot so background refreshes never clobber another active account. Omitting `<target>` on `agy` follows the active account (`--follow-active` default) and supports generation-aware handoff on clean exit.

```sh
subhop run claude personal -- -p "Summarize this module"
subhop run claude work --share-history=false -- --version
subhop run agy -- --help
subhop run agy main --follow-active --cross-account-resume --resume conv-123 -- --help
```

Flags:
- `--provider <claude|agy>`
- `--share-history`: share history/project dirs (default from `config.json`, `true`)
- `--follow-active`: observe registry `ActivationGen` on clean exit and hand off to the newly active account (default when `<target>` is omitted on `agy`)
- `--cross-account-resume`: explicit opt-in to pass `--resume <id>` across distinct accounts on handoff
- `--resume <id>`: explicit conversation ID to resume and track across managed handoffs

---

## Quota & Rotation Commands

### `subhop usage`

Display normalized remaining quota (`% left`, `0..100`) and reset countdowns. Reads from `usage-cache.json` by default; pass `--refresh` to fetch fresh readings under short-lived leases (`UsageCache`) with AIMD backoff and stale-on-error preservation.

```sh
subhop usage
subhop usage --provider agy --refresh
subhop usage --refresh --json
```

Flags: `--provider <claude|agy>`, `--refresh`, `--json`, `--no-color`, `--color`.

### `subhop rotate`

Select the highest-headroom eligible backup account (skipping disabled, quarantined, stale, and below-minimum accounts) when the active account falls at or below `--threshold` (or unconditionally with `--force`).

```sh
subhop rotate --provider claude --refresh
subhop rotate --provider agy --family gemini --min-remaining 20 --dry-run
subhop rotate --provider agy --family 3p --force --json
```

Flags:
- `--provider <claude|agy>`
- `--family <gemini|3p>`: filter `agy` quota buckets to Gemini models or 3rd-party (Claude/GPT) models
- `--threshold <pct>`: rotate when active remaining % is `<=` threshold (default `10`)
- `--min-remaining <pct>`: minimum remaining % required on backup target (default `25`)
- `--force`: rotate even if active account is healthy
- `--refresh`: fetch fresh quota readings before deciding
- `--dry-run`: preview decision without switching
- `--json`

---

## Vault, Backup & System Commands

### `subhop init`

One-step onboarding: creates `config.json` (if missing), detects and adopts live `claude` and `agy` sessions, and runs a read-only `doctor` summary.

```sh
subhop init
subhop init --dry-run --json
```

### `subhop doctor`

Strictly read-only diagnostic audit covering vault permissions (`0700`/`0600`), symlink safety, pending crash journals, unresolved refresh intents, and provider-specific checks (keyring/file sync, bypass markers, token expiry, Desktop/Hub processes). Prints copy-paste remediation commands next to any `warn` or `fail` check. Exits `0` if no `fail` checks exist, `1` otherwise.

```sh
subhop doctor
subhop doctor --provider agy --json
```

### `subhop export` & `subhop import`

Create and restore portable, authenticated archives (`subhop-export:v1`, PBKDF2-HMAC-SHA256 600,000 iterations + AAD-bound AES-256-GCM). Passphrases are never accepted on the command line (`argv`).

```sh
# Export using a 0600 passphrase file or stdin
subhop export -o accounts.subhop --passphrase-file ~/.subhop-pass
cat ~/.subhop-pass | subhop export -o accounts.subhop --passphrase-stdin

# Import (merge by default, or --purge to replace all existing accounts)
SUBHOP_EXPORT_PASSPHRASE="..." subhop import accounts.subhop
subhop import accounts.subhop --purge --yes --passphrase-file ~/.subhop-pass
```

### `subhop backup`, `subhop restore`, `subhop rebuild`

```sh
subhop backup list --provider claude
subhop backup create --provider claude
subhop restore --provider claude --latest --yes
subhop rebuild                     # reconstruct registry.json from authoritative vault snapshots
subhop rebuild --recover-journal   # recover a pending crash journal then rebuild registry
```

### `subhop config`

```sh
subhop config
subhop config --init
subhop config --path
subhop config --json
```

### `subhop completion`

Generate shell completion scripts with dynamic completion of saved account aliases, emails, and provider names:

```sh
# Bash
eval "$(subhop completion bash)"

# Zsh
eval "$(subhop completion zsh)"

# Fish
subhop completion fish | source
```

### `subhop version`, `subhop upgrade` (`update`), `subhop verify`

```sh
subhop version --verbose --json
subhop upgrade --check
subhop upgrade
subhop verify
```

`subhop upgrade` detects Homebrew-managed installations (`/opt/homebrew/`, `/home/linuxbrew/`, `/usr/local/Cellar/`) and instructs you to run `brew upgrade subhop` instead of overwriting the Cellar binary.

---

## Environment Variables

| Variable | Effect |
| --- | --- |
| `SUBHOP_HOME` | Override vault directory (default: `~/.config/subhop` on Linux, `~/Library/Application Support/subhop` on macOS, `%APPDATA%\subhop` on Windows) |
| `NO_COLOR` | Disable ANSI colors when set |
| `SUBHOP_AGY_STORAGE` | Override Antigravity credential backend (`auto`, `file`, `keyring`) |
| `SUBHOP_EXPORT_PASSPHRASE` | Passphrase for non-interactive `export`/`import` |
| `SUBHOP_NO_UPDATE_CHECK` | Disable update checks (also honors `DO_NOT_TRACK`) |
| `SUBHOP_AGY_CLIENT_ID` / `SUBHOP_AGY_CLIENT_SECRET` | Optional override for Antigravity OAuth client discovery |
| `CLAUDE_CONFIG_DIR` / `CLAUDE_SECURESTORAGE_CONFIG_DIR` | Respected identically to Claude Code's native path resolution |

---

## Troubleshooting

### Pending crash journal reported by `status` or `doctor`
If power was lost or a process was `SIGKILL`ed mid-switch, `.journal.json` remains in `SUBHOP_HOME`. Run:
```sh
subhop rebuild --recover-journal
```
Recovery reconciles against the latest vault generation so it never reinstalls a spent refresh token.

### Quarantined account (`invalid_grant` or interrupted refresh)
When a single-use refresh token fails or crashes mid-POST (leaving a `.refresh-intent-<id>.json` marker), `subhop` quarantines the slot so `rotate` skips it and never loops on a spent grant. Re-authenticate cleanly:
```sh
subhop login --provider claude --alias <alias> --activate
```

### Antigravity keyring/file drift or headless Linux without Secret Service
On headless Linux servers without a D-Bus keyring daemon, `agy` uses file fallback (`~/.gemini/antigravity-cli/antigravity-oauth-token`). Set `SUBHOP_AGY_STORAGE=file` (or `"agy_storage_mode": "file"` in `config.json`) if your system has no active Secret Service.

### Antigravity Desktop running during `--sync-desktop`
`subhop` refuses to mutate Desktop SQLite/LevelDB files while Antigravity Desktop or `agy --hub` is open. Either switch CLI-only (default) or pass `--sync-desktop --close-desktop --relaunch`.
