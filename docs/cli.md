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

Show the active account per provider, normalized remaining quota headroom, 5h/weekly windows, burn-rate pace cues (`surplus`, `fast ~1h40m left`), and any health warnings (pending crash journal, wiped live token, keyring/file drift).

```sh
subhop status
subhop status --provider claude
subhop status --no-usage --json
```

Flags: `--provider <claude|agy|codex|grok>`, `--no-usage`, `--json`, `--no-color`, `--color`.

### `subhop whoami` (`current`, `active`)

Instant (<10ms, zero network calls by default) summary of the currently active live account for each provider, inspecting live credentials directly on disk/keyring and flagging any drift against `registry.json`.

```sh
subhop whoami
subhop current --provider agy
subhop active --quota --json
```

Flags: `--provider <claude|agy|codex|grok>`, `--quota`, `--json`, `--no-color`, `--color`.

### `subhop list` (`ls`)

List all saved accounts with active marker (`*`), 1-based slot number, provider, alias, email/ID, plan/auth mode, 5h & weekly remaining %, reset countdowns, pace cues, and account status (`ok`, `quarantined`, `disabled`, `stale`).

```sh
subhop list
subhop ls --provider agy --json
```

Flags: `--provider <claude|agy|codex|grok>`, `--no-usage`, `--json`, `--no-color`, `--color`.

### `subhop use` (`switch`)

Switch the active account for a provider. Targets resolve by exact ID, alias, email, 1-based slot number, unambiguous prefix, or `-` (toggle to the previous account). Switching to the already-active account is an idempotent no-op returning exit `0`.

When run on an interactive terminal without a target, `subhop use` (or bare `subhop`) opens an instant raw-mode arrow-key TUI showing live color-coded quota bars, relative countdowns, exact local reset timestamps, live fuzzy filter (`/`), sort cycling (`s`), and instant jump-to-best (`b`).

For `claude`, `subhop use` writes `.credentials.json` first and `~/.claude.json` second with strictly advancing mtime and bumped `profileFetchedAt` so already-running `claude` sessions adopt the new account automatically without restart (unless `CLAUDE_CODE_OAUTH_TOKEN`, `ANTHROPIC_API_KEY`, or a non-first-party `ANTHROPIC_BASE_URL` overrides disk credentials, which `subhop doctor` flags).

For `agy`, `codex`, and `grok`, `subhop use` updates the active account for all new launches. Pass `--reload` (or run `subhop reload`) to restart already-running panes in `rex` or `tmux` with exact conversation-ID resume, original CLI flags preserved, and an automatic continuation prompt.

```sh
subhop use                                # interactive TTY picker
subhop use claude work                    # switch by provider + alias
subhop use agy main --reload              # switch and live-reload active/quota-stalled agy panes
subhop use personal@example.com           # unambiguous email across providers
subhop use claude -                       # toggle back to previous Claude account
subhop use agy paygo --dry-run            # preview without writing live files
subhop use agy main --sync-desktop --close-desktop --relaunch
```

Flags:
- `--provider <claude|agy|codex|grok>`: disambiguate target provider
- `--best`: automatically select and switch to the best healthy account (supports `--strategy`, `--bucket`, `--min-pct`, `--dry-run`, `--reload`)
- `--strategy <most-headroom|weekly-first|5h-first|priority-weekly-first>`: ranking strategy when `--best` is set
- `--bucket <name>`: optional quota bucket filter when `--best` is set (`gemini`, `claude`, `fable`, `claude/gpt`, `codex`, `grok`)
- `--min-pct <pct>`: minimum remaining % threshold when `--best` is set (default `5`)
- `--include-api-key`: with `--best`, allow saved pay-per-token accounts (Claude/Codex/Grok API keys and Antigravity GCP Pay-As-You-Go profiles) strictly as last-resort fallback when no OAuth account is eligible (default from `config.json` `auto_include_api_key`, `false`)
- `--dry-run`: preview without mutating live credentials (also previews `--reload` without sending terminal input)
- `--force`: quarantine unrecognized/corrupt live credentials into `backups/foreign-*.enc` and proceed (when combined with `--reload`, also interrupts busy panes)
- `--sync-desktop`: (`agy`) also sync Antigravity Desktop profile state
- `--close-desktop`: (`agy`) stop running Desktop / `agy --hub` before syncing
- `--relaunch`: (`agy`) relaunch Desktop after syncing
- `--reload`: (`agy`, `codex`, `grok`) reload active (quota-stalled) multiplexer panes (`rex`/`tmux`) after switching, leaving idle panes alone
- `--mux <auto|rex|tmux>`: multiplexer backend for `--reload` (default `auto`)
- `--session <name>`: restrict `--reload` to one multiplexer session
- `--pane <id>` / `--block <id>`: restrict `--reload` to specific pane/block IDs (repeatable)
- `--include-idle`: with `--reload`, also reload idle panes that are not currently working
- `--all`: with `--reload`, reload all panes (interrupt busy panes and include idle panes)
- `--include-self`: with `--reload`, include caller's own block/pane if running the target CLI
- `--prompt <text>` / `--no-prompt`: customize or disable the post-resume continuation prompt
- `--timeout <duration>`: per-pane reload timeout override
- `--json`: structured JSON result

### `subhop best`

Select and switch to the best healthy account using `internal/rank` (backed by `specs/BestSelection.tla`). Skips disabled, quarantined, unauthenticated/errored (when healthy candidates exist), and exhausted (`<= --min-pct`, default `5%`) accounts with deterministic tie-breaking (`headroom -> reset -> active -> email`).

When invoked bare (`subhop best`), if exactly one provider has multiple saved accounts, `subhop` targets that provider automatically. Pass `--all` to switch every multi-account provider to its best healthy slot in one command.

If the top account is already active, `subhop best` exits `0` with `already_best: true` without touching live credentials. Quota reads strictly reuse `UsageCache` (never triggering extra bursts or bypassing active HTTP 429 backoffs).

```sh
subhop best                                          # smart bare switch (or hint if >1 multi-account providers)
subhop best --all                                    # switch every multi-account provider to its best slot
subhop best agy --strategy priority-weekly-first     # honor priority tier, then soonest weekly reset
subhop best agy --strategy weekly-first --dry-run    # preview soonest expiring weekly quota above 5%
subhop best claude --bucket fable --min-pct 10       # rank by Fable bucket headroom above 10%
subhop use agy --best --reload                       # equivalent flag on use, with live pane reload
```

Flags:
- `--provider <claude|agy|codex|grok>`: target provider (or positional `[provider]`)
- `--all`: switch every multi-account provider to its best healthy account (single-account providers skipped cleanly)
- `--strategy <most-headroom|weekly-first|5h-first|priority-weekly-first>`: ranking strategy (default from `config.json` `default_strategy`, or `most-headroom`)
- `--bucket <name>`: case-insensitive bucket filter (`gemini`, `claude`, `fable`, `claude/gpt`, `codex`, `grok`)
- `--min-pct <pct>`: skip accounts at or below this remaining % (default `5`)
- `--include-api-key`: allow saved pay-per-token accounts (Claude/Codex/Grok API keys and Antigravity GCP Pay-As-You-Go profiles) strictly as last-resort fallback when no OAuth account is eligible (default from `config.json` `auto_include_api_key`, `false`)
- `--dry-run`: print ranked candidates per provider without switching
- `--reload` (plus `--mux`, `--session`, `--pane`, `--block`, `--include-idle`, `--all`, `--force`, `--include-self`, `--prompt`, `--no-prompt`, `--timeout`): reload active multiplexer panes after switching
- `--json`, `--no-color`, `--color`

### `subhop statusline`

0ms strictly cache-only status bar output for shell prompts, `tmux`, `rex`, and Starship. Performs zero network calls and never mutates `UsageCache` leases (reads only `UsageCache.Peek` + local live identity). Uses compact smart labels (alias if set, else email local-part, adding a concise domain stem only when two active accounts share a local-part).

```sh
subhop statusline                        # compact: agy:main 87% (46m) | claude:work 100%
subhop statusline --format short         # ultra-compact: agy:87% | claude:100%
subhop statusline --max-age 10m          # append ~ when cached quota is older than 10m
subhop statusline --provider agy --warn-pct 20 --no-color
subhop statusline --json
```

Flags:
- `--provider <agy|claude|codex|grok>`: filter to a single provider
- `--format <compact|short|json>`: output format (default `compact`)
- `--warn-pct <pct>`: warn threshold (default from `config.json` `warn_pct`, or `15`; marks `<= warn-pct` in red with `!`)
- `--max-age <duration>`: mark cached quotas older than this duration with a stale `~` indicator (default `10m`)
- `--json`, `--no-color`, `--color`

### `subhop auto`

Automatic subscription limit detection and failover. Monitors active accounts (strictly obeying `UsageCache` freshness floors and HTTP 429 backoffs; never busting cache or holding locks across network I/O) and switches to the next best healthy account via `internal/rank` only when the active account hits the configured limit (`<= trigger_pct`, default `1%`).

Built-in anti-thrash guards (formally verified in `specs/AutoFailover.tla`):
- **Fail-closed on quota errors**: never switches when the active account's quota is missing or transient-errored.
- **Hysteresis**: candidate must have remaining headroom `>= min_pct` (default `5%`) AND `>= active_pct + min_gain_pct` (default `+5%`).
- **Cooldown**: enforces a per-provider switch cooldown (default `5m`, persisted in `<DataDir>/auto-state.json`).
- **Rolling rate cap**: caps automatic switches per provider within a rolling `1h` window (default `6/hr`).
- **Safe active-only reload**: after switching `agy`, `codex`, or `grok`, reloads quota-stalled `rex`/`tmux` panes immediately, defers busy panes until they finish or stall for catch-up reload, and leaves idle (non-working) panes completely alone (cleanly skipping if no multiplexer is running). `claude` hot-swaps natively.
- **Opt-in Antigravity 3p bucket failover**: by default `subhop auto` watches `agy` Gemini quota so exhausting 3p (Claude/GPT) does not interrupt Gemini sessions or lock out accounts with high Gemini headroom. Enable `auto_include_3p` (`subhop auto install --include-3p`, `subhop config set auto_include_3p true`, or `SUBHOP_AUTO_INCLUDE_3P=1`) to trigger failover when either Gemini or 3p runs out, preferring dual-healthy backups without stranding partial-bucket headroom or ping-ponging between complementary single-bucket accounts.
- **Opt-in last-resort pay-per-token fallback & auto-return**: when `auto_include_api_key` is enabled (`subhop config set auto_include_api_key true`, `SUBHOP_AUTO_INCLUDE_API_KEY=1`, or `--include-api-key`; default `false`), `subhop auto` always prefers eligible OAuth accounts first and falls back to a saved pay-per-token account (Claude/Codex/Grok API key or Antigravity GCP Pay-As-You-Go) only when every OAuth account is exhausted. Once active on a pay-per-token account, each tick checks whether any OAuth account has recovered (`remaining >= max(auto_min_pct, auto_trigger_pct + auto_min_gain_pct)`, fresh non-stale quota, respecting cooldown and rate cap) and automatically switches back to the best recovered OAuth account.
- **Kill switch**: `SUBHOP_AUTO_DISABLE=1` immediately disables all auto-failover ticks without modifying `config.json`.

```sh
subhop auto status                                   # show config, daemon state, preview, and recent history
subhop auto tick --dry-run                           # preview one failover check without switching
subhop auto tick --provider agy --trigger-pct 1      # run one immediate check for agy
subhop auto run --interval 60s --provider agy,claude # run foreground loop until SIGINT/SIGTERM
subhop auto install --interval 60s --provider all --include-3p # install systemd --user timer (Linux) or launchd agent (macOS)
subhop auto off                                      # disable auto-failover and pause installed scheduler
subhop auto on                                       # re-enable auto-failover and resume installed scheduler
subhop auto uninstall                                # remove background scheduler and disable auto-failover
```

### `subhop watch`

Persistent alt-screen live quota dashboard refreshing strictly on `UsageCache` cadence (never busting the 180s Claude/Codex/Grok floor, 60s Agy floor, or active HTTP 429 backoffs). Displays non-blocking background `rex`/`tmux` live session badges (e.g. `3 agy panes (1 stalled, 1 idle, 1 busy)`). Pass `--auto` to run automatic limit failover on each refresh cycle.

```sh
subhop watch
subhop watch --provider agy --interval 5s
subhop watch --layout cards
subhop watch --auto
```

Keys (shared with the interactive `subhop` picker where applicable):
- `↑` / `↓` (`j` / `k`), `PgUp` / `PgDn`, `Home` / `End` (`g` / `G`): move selection
- `/`: live fuzzy filter matching alias, email, provider, or plan (`Esc` clears filter first)
- `s`: cycle sort order (`default` -> `headroom` -> `reset`), automatically remembered in `config.json` (`tui_sort`; override with `SUBHOP_TUI_SORT`)
- `v` / `V`: cycle forward/backward through 5 built-in layouts (`matrix`, `table`, `split`, `cards`, `classic`), automatically remembered in `config.json` (`tui_layout`; override with `--layout` or `SUBHOP_LAYOUT`)
- `Tab` / `Shift+Tab` (or clicking a provider tab): filter by provider tab, automatically remembered in `config.json` (`tui_tab`; strictly view-only, never alters CLI behavior or `watch --auto`; override with `--provider` or `SUBHOP_TUI_TAB`)
- `0` (or `subhop config reset-view`): reset remembered TUI tab, sort, and layout back to defaults (`All` or `default_provider`, `sort:default`, `view:matrix`)
- `Enter`: switch to highlighted account in-place
- `b`: switch active tab/highlighted provider to its `--best` account (non-blocking, `Ctrl+C` cancels immediately)
- `a`: set or edit alias inline without leaving the TUI
- `d`: toggle `disabled` state on the highlighted account inline
- `r`: manual quota refresh (strictly honoring active HTTP 429 backoffs)
- `R`: reload quota-stalled `agy`/`codex`/`grok` panes inline without leaving the TUI (or tap the inline `[Reload]` pill on the `sessions:` badge when stalled panes exist)
- `?`: open the interactive Actions & Shortcuts menu (tap any row to execute, or press `Esc`/`?`/`q` to close)
- `Tab` / `Shift+Tab` (`←` / `→`): cycle provider filter (`All` / `Claude` / `Antigravity` / `Codex` / `Grok`)
- `1`-`9`: jump to slot
- `q` / `Esc` / `Ctrl+C`: quit cleanly and restore terminal state
- Mouse & touch (SGR 1006 / X10): click or tap provider tabs, `[sort:...]`, `[view:...]`, account rows or 2-column bento cards (highlights without accidental switching), scroll wheel / swipe-scroll, empty-state `[Clear filter]` / `[Show All]` buttons, and keycap footer actions (press-and-release with drag-off cancellation); set `SUBHOP_NO_MOUSE=1` to opt out of mouse capture

### `subhop reload`

Reload running `agy`, `codex`, or `grok` TUI panes in `rex` or `tmux` so they pick up newly switched credentials without losing conversation context or startup flags (`--dangerously-skip-permissions`, `--mode`, `--model`, `--effort`, `--add-dir`, `--agent`, `--project`, `--sandbox`, `--remote-control`, `--settings`, etc.).

Before exiting each pane, `subhop reload`:
1. Classifies panes as `stalled` (quota-stalled mid-work, reloaded by default), `busy` (actively streaming or running tools, skipped by default or deferred by `subhop auto`), `idle` (sitting at prompt and not currently working, left alone by default), `self` (`REX_BLOCK` / `TMUX_PANE`), or `other` (non-target shells, always ignored).
2. Captures the live process argv (via `/proc/<pid>/cmdline` on Linux or `ps` on macOS) and strips only old resume/initial-prompt flags (`-c`, `--continue`, `-r`, `--resume`, `--conversation`, `-i`, `--prompt-interactive`, `-p`, `--print`, `--prompt`).
3. Dismisses open modals (`Escape`), sends `/exit`, waits for shell return, and extracts the exact conversation UUID using a strict canonical UUID regex (rejecting any non-UUID text to prevent shell injection).
4. Relaunches with preserved flags and conversation resume in the same pane (preserving cwd and environment), waits for the prompt, dismisses any startup toast, and sends the continuation prompt.

Note: `claude` adopts credential switches natively without restart (`subhop reload --provider claude` exits `0` with an informational note).

```sh
subhop reload --dry-run                   # preview detected agy panes and preserved flags
subhop reload --provider codex --dry-run  # preview detected codex panes
subhop reload --provider grok --dry-run   # preview detected grok panes
subhop reload --session work              # reload quota-stalled panes in session "work" (leaves idle alone)
subhop reload --include-idle              # also reload idle panes that are not currently working
subhop reload --block 01a25828 --force    # interrupt and reload a specific busy block
subhop reload --all                       # reload all panes (stalled, busy, and idle)
subhop reload --no-prompt                 # resume without sending a continuation prompt
subhop reload --prompt "resume task"      # custom continuation prompt
```

Flags:
- `--provider <agy|codex|grok|claude>`: target provider (default `agy`)
- `--mux <auto|rex|tmux>`: terminal multiplexer backend (default `auto`)
- `--session <name>`: restrict to one multiplexer session
- `--pane <id>` / `--block <id>`: target specific pane/block IDs (repeatable)
- `--include-idle`: also reload idle panes that are not currently working
- `--force`: also interrupt and reload busy panes
- `--all`: reload all panes (interrupt busy panes and include idle panes)
- `--include-self`: include caller's own block/pane if running the target CLI
- `--prompt <text>`: continuation prompt (default `"this session was restarted, please continue where you left off, and if you hit quota limits those have likely gone back up now"`)
- `--no-prompt`: skip sending a continuation prompt after resume
- `--dry-run`: discover, classify, and preview relaunch commands without sending input
- `--timeout <duration>`: per-pane timeout override (e.g. `30s`)
- `--json`, `--no-color`, `--color`

### `subhop add`

Adopt the currently logged-in `claude`, `agy`, `codex`, or `grok` CLI session into the encrypted vault without re-authenticating (including an active Claude Code managed API key), or store a managed API key directly into the vault without passing raw keys in `argv`. Note that non-dry-run commands (`status`, `list`, `usage`, `use`, `best`, `watch`, `auto tick`) also automatically adopt any authenticated live session when that provider currently has zero saved accounts.

```sh
subhop add --provider claude --alias work
subhop add --provider claude --api-key --alias api-fallback
subhop add --provider claude --api-key-env ANTHROPIC_API_KEY --alias api-fallback
printf '%s\n' "$ANTHROPIC_API_KEY" | subhop add --provider claude --api-key-stdin --alias api-fallback
subhop add --provider agy --alias main --json
subhop add --provider codex --alias personal
subhop add --provider grok --alias main
```

Flags:
- `--provider <claude|agy|codex|grok>`
- `--alias <name>`
- `--api-key`: (`claude`) store a managed Anthropic API key (`sk-ant-...`; rejects OAuth `sk-ant-oat`/`sk-ant-ort` tokens) by reading from `--api-key-env`, stdin (piped or `--api-key-stdin`), or a no-echo TTY prompt without activating it by default
- `--api-key-env <VAR>`: (`claude`) read the Anthropic API key from environment variable `<VAR>` (implies `--api-key`)
- `--api-key-stdin`: (`claude`) read the Anthropic API key from stdin (implies `--api-key`)
- `--activate`: with `--api-key`, immediately switch Claude Code to the newly added API-key account
- `--json`

### `subhop login`

Authenticate a new account in an isolated environment and store it in the vault.

```sh
subhop login --provider claude --alias personal
subhop login --provider agy --alias consumer --method native
subhop login --provider agy --gcp --project my-gcp-proj --region us --alias paygo
subhop login --provider codex --alias work --activate
subhop login --provider grok --alias personal --activate
```

Flags:
- `--provider <claude|agy|codex|grok>`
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

Flags: `--provider <claude|agy|codex|grok>`, `-y`/`--yes` (required in non-TTY mode), `--json`.

### `subhop alias`, `subhop disable`, `subhop enable`, `subhop priority`

Manage per-account metadata under `ToolLock`:
- `alias`: assign or update a short alias (alphanumeric, `-`, `_`; `-` alone is reserved for previous-account switching).
- `disable` / `enable`: exclude or re-include a saved account from automatic `best` / `rotate` selection without deleting it (disabled accounts remain manually switchable via explicit `subhop use`).
- `priority`: set a priority tier (`0`-`1000`, default `0`) honored by `--strategy priority-weekly-first`.

```sh
subhop alias claude work@example.com work
subhop disable agy backup
subhop enable agy backup
subhop priority agy main 100
```

Flags: `--provider <claude|agy|codex|grok>`, `--json`.

### `subhop run`

Launch an isolated session for `claude`, `agy`, `codex`, or `grok`, forwarding all arguments after `--` and returning the child exit code:

- **Claude Code (`claude`)**: uses a dedicated `CLAUDE_CONFIG_DIR` under `<DataDir>/sessions/claude/<id>/` while preserving your global active login.
- **Antigravity (`agy`)**: uses an isolated per-account profile home under `<DataDir>/sessions/agy-profiles/<id>/` with `AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1`, syncing refreshed tokens back strictly to the owning account's vault slot so background refreshes never clobber another active account. Omitting `<target>` on `agy` follows the active account (`--follow-active` default) and supports generation-aware handoff on clean exit.
- **OpenAI Codex (`codex`)**: uses an isolated `CODEX_HOME` per slot so parallel Codex runs never collide.
- **Grok CLI (`grok`)**: uses an isolated `GROK_HOME` per slot (`<DataDir>/sessions/grok/<id>/`), syncing refreshed tokens back to the owning slot on exit.
- **`--best`**: resolves the healthiest eligible slot via `internal/rank` (reusing `UsageCache` with zero extra quota bursts) and launches directly on that account.

```sh
subhop run agy --best -- --help
subhop run claude --best --strategy weekly-first -- -p "Review this diff"
subhop run claude personal -- -p "Summarize this module"
subhop run claude work --share-history=false -- --version
subhop run agy main --follow-active --cross-account-resume --resume conv-123 -- --help
```

Flags:
- `--provider <claude|agy|codex|grok>`
- `--best`: pick the best healthy account automatically (supports `--strategy`, `--bucket`, `--min-pct`)
- `--share-history`: share history/project dirs (default from `config.json`, `true`)
- `--follow-active`: observe registry `ActivationGen` on clean exit and hand off to the newly active account (default when `<target>` is omitted on `agy`)
- `--cross-account-resume`: explicit opt-in to pass `--resume <id>` across distinct accounts on handoff
- `--resume <id>`: explicit conversation ID to resume and track across managed handoffs

---

## Quota & Rotation Commands

### `subhop usage`

Display normalized remaining quota (`% left`, `0..100`), local reset times, and burn-rate pace cues. Reads from `usage-cache.json` by default; pass `--refresh` to fetch fresh readings under short-lived leases (`UsageCache`) with AIMD backoff and stale-on-error preservation.

```sh
subhop usage
subhop usage --provider agy --refresh
subhop usage --refresh --json
```

Flags: `--provider <claude|agy|codex|grok>`, `--refresh`, `--json`, `--no-color`, `--color`.

### `subhop rotate`

Delegate selection to the shared `internal/rank` engine (mapping `--family` to `--bucket`) to switch to the highest-headroom eligible backup account when the active account falls at or below `--threshold` (or unconditionally with `--force`).

```sh
subhop rotate --provider claude --refresh
subhop rotate --provider agy --family gemini --min-remaining 20 --dry-run
subhop rotate --provider agy --family 3p --force --json
```

Flags:
- `--provider <claude|agy|codex|grok>`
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

One-step onboarding: creates `config.json` (if missing), detects and adopts live `claude`, `agy`, `codex`, and `grok` sessions, and runs a read-only `doctor` summary.

```sh
subhop init
subhop init --dry-run --json
```

### `subhop doctor`

Diagnostic audit covering vault permissions (`0700`/`0600`), symlink safety, pending crash journals, unresolved refresh intents, and provider-specific checks (keyring/file sync, bypass markers, token expiry, duplicate refresh lineage, Desktop/Hub processes). Prints copy-paste remediation commands next to any `warn` or `fail` check. Exits `0` if no `fail` checks exist, `1` otherwise.

Pass `--fix` to safely repair deterministic local issues (tighten `0644`/`0755` vault permissions to `0600`/`0700`, clean verified stale locks, recover pending crash journals, adopt unregistered live CLI sessions, and clear provably false quarantine on healthy live credentials). `--fix` never deletes user accounts or makes destructive remote calls.

```sh
subhop doctor
subhop doctor --fix --dry-run
subhop doctor --fix
subhop doctor --provider agy --json
```

Flags: `--provider <claude|agy|codex|grok>`, `--fix`, `--dry-run`, `--json`.

### `subhop export` & `subhop import`

Create and restore portable, authenticated archives (`subhop-export:v1`, PBKDF2-HMAC-SHA256 600,000 iterations + AAD-bound AES-256-GCM). Passphrases are never accepted on the command line (`argv`).

```sh
# Export using a 0600 passphrase file or stdin
subhop export --provider agy -o accounts.subhop --passphrase-file ~/.subhop-pass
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

Inspect, initialize, get, or atomically set validated `config.json` settings under `ToolLock` (`auto_reload`, `claude_auto_approve_moves`, `default_strategy`, `agy_storage_mode`, `warn_pct`, `default_provider`, etc.).

```sh
subhop config
subhop config --init
subhop config --path
subhop config get default_strategy
subhop config set auto_reload true
subhop config set auto_include_api_key true
subhop config set claude_auto_approve_moves false
subhop config set default_strategy priority-weekly-first
subhop config set warn_pct 20 --json
```

### `subhop shell-init` & `subhop completion`

`shell-init` emits eval-ready shell setup combining dynamic completions, optional ergonomic aliases (`--with-aliases`: `shb='subhop best'`, `shw='subhop watch'`, `shs='subhop status'`), and an optional 0ms cache-only prompt helper (`--with-prompt`: `_subhop_statusline` using `subhop statusline --format compact`):

```sh
# Zsh (~/.zshrc)
eval "$(subhop shell-init zsh)"
eval "$(subhop shell-init zsh --with-aliases --with-prompt)"

# Bash (~/.bashrc)
eval "$(subhop shell-init bash --with-aliases --with-prompt)"

# Fish (~/.config/fish/config.fish)
subhop shell-init fish --with-aliases --with-prompt | source
```

Raw completion scripts are also available via `subhop completion <bash|zsh|fish>` (for `fpath` / vendor-completions packaging).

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
| `SUBHOP_AUTO_RELOAD` | Auto-reload active/quota-stalled `agy`/`codex`/`grok` panes after switch without prompting when set to `1`/`true` |
| `SUBHOP_AUTO_INCLUDE_API_KEY` | Override `auto_include_api_key` (`true`/`false`/`1`/`0`; default `false`). Enables last-resort failover to saved API-key accounts when all OAuth accounts are exhausted and automatic return to OAuth on recovery |
| `SUBHOP_AUTO_INCLUDE_3P` | Override `auto_include_3p` (`true`/`false`/`1`/`0`; default `false`). On `agy`, also auto-failover when 3p (Claude/GPT) quota hits `auto_trigger_pct` |
| `SUBHOP_CLAUDE_AUTO_APPROVE_MOVES` | Override `claude_auto_approve_moves` (`true`/`false`/`1`/`0`/`yes`/`no`/`on`/`off`; default `true`). Controls automatic `~/.claude.json` `approvedAccountMoves` writes and `<configHome>/settings.json` switch-dialog suppression env vars (`CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG="1"`, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY="1"`, `DISABLE_COST_WARNINGS="1"`), preventing Claude Code's "This session belongs to another account" modal across OAuth <-> OAuth and OAuth <-> API-key switches, inline feedback survey prompts, and `$5` API-key cost threshold modals (explicit user string overrides such as `"0"` or `"false"` are preserved). Set to `0` or `false` to stop future writes while leaving existing entries untouched; setting `claude_auto_approve_moves` back to `true` via `subhop config set` syncs immediately |
| `SUBHOP_EXPORT_PASSPHRASE` | Passphrase for non-interactive `export`/`import` |
| `SUBHOP_NO_UPDATE_CHECK` | Disable update checks (also honors `DO_NOT_TRACK`) |
| `SUBHOP_AGY_CLIENT_ID` / `SUBHOP_AGY_CLIENT_SECRET` | Optional override for Antigravity OAuth client discovery |
| `CLAUDE_CONFIG_DIR` / `CLAUDE_SECURESTORAGE_CONFIG_DIR` | Respected identically to Claude Code's native path resolution |
| `CODEX_HOME` | Respected identically to OpenAI Codex CLI's native path resolution |
| `GROK_HOME` | Respected identically to Grok CLI's native path resolution |

---

## Troubleshooting

### Pending crash journal reported by `status` or `doctor`
If power was lost or a process was `SIGKILL`ed mid-switch, `.journal.json` remains in `SUBHOP_HOME`. Run:
```sh
subhop doctor --fix
# or explicitly:
subhop rebuild --recover-journal
```
Recovery reconciles against the latest vault generation so it never reinstalls a spent refresh token.

### Quarantined account (`invalid_grant` or interrupted refresh)
When a single-use refresh token fails or crashes mid-POST (leaving a `.refresh-intent-<id>.json` marker), `subhop` quarantines the slot so `best` / `rotate` skips it and never loops on a spent grant. Re-authenticate cleanly:
```sh
subhop login --provider claude --alias <alias> --activate
```

### Antigravity keyring/file drift or headless Linux without Secret Service
On headless Linux servers without a D-Bus keyring daemon, `agy` uses file fallback (`~/.gemini/antigravity-cli/antigravity-oauth-token`). Set `SUBHOP_AGY_STORAGE=file` (or `subhop config set agy_storage_mode file`) if your system has no active Secret Service.

### Antigravity Desktop running during `--sync-desktop`
`subhop` refuses to mutate Desktop SQLite/LevelDB files while Antigravity Desktop or `agy --hub` is open. Either switch CLI-only (default) or pass `--sync-desktop --close-desktop --relaunch`.
