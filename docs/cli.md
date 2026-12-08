# CLI Reference & Troubleshooting

Complete command, flag, environment variable, and troubleshooting guide for `cliswap`.

---

## Global Flags

Global flags can be placed before the subcommand (and `--json`, `--no-color`, `--color` are also accepted after subcommand arguments):

| Flag | Description |
| --- | --- |
| `--json` | Emit structured JSON output suitable for scripts and tooling |
| `--no-color` | Disable ANSI colors (also enabled automatically when `NO_COLOR` is set) |
| `--color` | Force ANSI colors even when stdout is not a TTY |
| `-q`, `--quiet` | Suppress non-essential status lines |
| `-v`, `--version` | Print `cliswap` version |
| `-h`, `--help` | Show CLI usage and examples |

---

## Account Commands

### `cliswap status`

Show the active account per provider, normalized remaining quota headroom, 5h/weekly windows, and any health warnings (pending crash journal, wiped live token, keyring/file drift).

```sh
cliswap status
cliswap status --provider claude
cliswap status --no-usage --json
```

Flags: `--provider <claude|agy>`, `--no-usage`, `--json`, `--no-color`, `--color`.

### `cliswap list` (`ls`)

List all saved accounts with active marker (`*`), 1-based slot number, provider, alias, email/ID, plan/auth mode, 5h & weekly remaining %, reset countdowns, and account status (`ok`, `quarantined`, `disabled`, `stale`).

```sh
cliswap list
cliswap ls --provider agy --json
```

Flags: `--provider <claude|agy>`, `--no-usage`, `--json`, `--no-color`, `--color`.

### `cliswap use` (`switch`)

Switch the active account for a provider. Targets resolve by exact ID, alias, email, 1-based slot number, unambiguous prefix, or `-` (toggle to the previous account). Switching to the already-active account is an idempotent no-op returning exit `0`.

When run on an interactive terminal without a target, `cliswap use` opens a numbered picker showing normalized quota headroom for every saved account.

```sh
cliswap use                                # interactive TTY picker
cliswap use claude work                    # switch by provider + alias
cliswap use personal@example.com           # unambiguous email across providers
cliswap use claude -                       # toggle back to previous Claude account
cliswap use agy paygo --dry-run            # preview without writing live files
cliswap use agy main --sync-desktop --close-desktop --relaunch
```

Flags:
- `--provider <claude|agy>`: disambiguate target provider
- `--dry-run`: preview without mutating live credentials
- `--force`: quarantine unrecognized/corrupt live credentials into `backups/foreign-*.enc` and proceed
- `--sync-desktop`: (`agy`) also sync Antigravity Desktop profile state
- `--close-desktop`: (`agy`) stop running Desktop / `agy --hub` before syncing
- `--relaunch`: (`agy`) relaunch Desktop after syncing
- `--json`: structured JSON result

### `cliswap add`

Adopt the currently logged-in `claude` or `agy` CLI session into the encrypted vault without re-authenticating.

```sh
cliswap add --provider claude --alias work
cliswap add --provider agy --alias main --json
```

Flags: `--provider <claude|agy>`, `--alias <name>`, `--json`.

### `cliswap login`

Authenticate a new account in an isolated environment and store it in the vault.

```sh
cliswap login --provider claude --alias personal
cliswap login --provider agy --alias consumer --method native
cliswap login --provider agy --gcp --project my-gcp-proj --region us --alias paygo
```

Flags:
- `--provider <claude|agy>`
- `--alias <name>`
- `--method <native|oauth>`: `native` (default) or PKCE `oauth`
- `--gcp`, `--project <id>`, `--region <global|us|eu>`: (`agy`) GCP PayGo profile options
- `--no-browser`: print auth URL instead of opening browser
- `--activate`: immediately activate the newly logged-in account
- `--json`

### `cliswap remove` (`rm`)

Delete a saved account's vault snapshot, sidecars, and registry record. Does not revoke remote OAuth sessions.

```sh
cliswap remove claude old-acct --yes
cliswap rm agy paygo -y --json
```

Flags: `--provider <claude|agy>`, `-y`/`--yes` (required in non-TTY mode), `--json`.

### `cliswap alias`

Assign or update a short alias for an existing account (alphanumeric, `-`, `_`; `-` alone is reserved for previous-account switching).

```sh
cliswap alias claude work@example.com work
cliswap alias agy acct_1a2b3c4d5e main
```

Flags: `--provider <claude|agy>`, `--json`.

### `cliswap run`

Launch an isolated parallel Claude Code session using a dedicated `CLAUDE_CONFIG_DIR` under `<DataDir>/sessions/claude/<id>/` while preserving your default active session untouched. Forwards all arguments after `--` and returns the child exit code.

```sh
cliswap run --provider claude personal -- -p "Summarize this module"
cliswap run claude work --share-history=false -- --version
```

Flags: `--provider claude`, `--share-history` (default from `config.json`, `true`).

---

## Quota & Rotation Commands

### `cliswap usage`

Display normalized remaining quota (`% left`, `0..100`) and reset countdowns. Reads from `usage-cache.json` by default; pass `--refresh` to fetch fresh readings under short-lived leases (`UsageCache`) with AIMD backoff and stale-on-error preservation.

```sh
cliswap usage
cliswap usage --provider agy --refresh
cliswap usage --refresh --json
```

Flags: `--provider <claude|agy>`, `--refresh`, `--json`, `--no-color`, `--color`.

### `cliswap rotate`

Select the highest-headroom eligible backup account (skipping disabled, quarantined, stale, and below-minimum accounts) when the active account falls at or below `--threshold` (or unconditionally with `--force`).

```sh
cliswap rotate --provider claude --refresh
cliswap rotate --provider agy --family gemini --min-remaining 20 --dry-run
cliswap rotate --provider agy --family 3p --force --json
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

### `cliswap init`

One-step onboarding: creates `config.json` (if missing), detects and adopts live `claude` and `agy` sessions, and runs a read-only `doctor` summary.

```sh
cliswap init
cliswap init --dry-run --json
```

### `cliswap doctor`

Strictly read-only diagnostic audit covering vault permissions (`0700`/`0600`), symlink safety, pending crash journals, unresolved refresh intents, and provider-specific checks (keyring/file sync, bypass markers, token expiry, Desktop/Hub processes). Prints copy-paste remediation commands next to any `warn` or `fail` check. Exits `0` if no `fail` checks exist, `1` otherwise.

```sh
cliswap doctor
cliswap doctor --provider agy --json
```

### `cliswap export` & `cliswap import`

Create and restore portable, authenticated archives (`cliswap-export:v1`, PBKDF2-HMAC-SHA256 600,000 iterations + AAD-bound AES-256-GCM). Passphrases are never accepted on the command line (`argv`).

```sh
# Export using a 0600 passphrase file or stdin
cliswap export -o accounts.cliswap --passphrase-file ~/.cliswap-pass
cat ~/.cliswap-pass | cliswap export -o accounts.cliswap --passphrase-stdin

# Import (merge by default, or --purge to replace all existing accounts)
CLISWAP_EXPORT_PASSPHRASE="..." cliswap import accounts.cliswap
cliswap import accounts.cliswap --purge --yes --passphrase-file ~/.cliswap-pass
```

### `cliswap backup`, `cliswap restore`, `cliswap rebuild`

```sh
cliswap backup list --provider claude
cliswap backup create --provider claude
cliswap restore --provider claude --latest --yes
cliswap rebuild                     # reconstruct registry.json from authoritative vault snapshots
cliswap rebuild --recover-journal   # recover a pending crash journal then rebuild registry
```

### `cliswap config`

```sh
cliswap config
cliswap config --init
cliswap config --path
cliswap config --json
```

### `cliswap completion`

Generate shell completion scripts with dynamic completion of saved account aliases, emails, and provider names:

```sh
# Bash
eval "$(cliswap completion bash)"

# Zsh
eval "$(cliswap completion zsh)"

# Fish
cliswap completion fish | source
```

### `cliswap version`, `cliswap upgrade` (`update`), `cliswap verify`

```sh
cliswap version --verbose --json
cliswap upgrade --check
cliswap upgrade
cliswap verify
```

`cliswap upgrade` detects Homebrew-managed installations (`/opt/homebrew/`, `/home/linuxbrew/`, `/usr/local/Cellar/`) and instructs you to run `brew upgrade cliswap` instead of overwriting the Cellar binary.

---

## Environment Variables

| Variable | Effect |
| --- | --- |
| `CLISWAP_HOME` | Override vault directory (default: `~/.config/cliswap` on Linux, `~/Library/Application Support/cliswap` on macOS, `%APPDATA%\cliswap` on Windows) |
| `NO_COLOR` | Disable ANSI colors when set |
| `CLISWAP_AGY_STORAGE` | Override Antigravity credential backend (`auto`, `file`, `keyring`) |
| `CLISWAP_EXPORT_PASSPHRASE` | Passphrase for non-interactive `export`/`import` |
| `CLISWAP_NO_UPDATE_CHECK` | Disable update checks (also honors `DO_NOT_TRACK`) |
| `CLISWAP_AGY_CLIENT_ID` / `CLISWAP_AGY_CLIENT_SECRET` | Optional override for Antigravity OAuth client discovery |
| `CLAUDE_CONFIG_DIR` / `CLAUDE_SECURESTORAGE_CONFIG_DIR` | Respected identically to Claude Code's native path resolution |

---

## Troubleshooting

### Pending crash journal reported by `status` or `doctor`
If power was lost or a process was `SIGKILL`ed mid-switch, `.journal.json` remains in `CLISWAP_HOME`. Run:
```sh
cliswap rebuild --recover-journal
```
Recovery reconciles against the latest vault generation so it never reinstalls a spent refresh token.

### Quarantined account (`invalid_grant` or interrupted refresh)
When a single-use refresh token fails or crashes mid-POST (leaving a `.refresh-intent-<id>.json` marker), `cliswap` quarantines the slot so `rotate` skips it and never loops on a spent grant. Re-authenticate cleanly:
```sh
cliswap login --provider claude --alias <alias> --activate
```

### Antigravity keyring/file drift or headless Linux without Secret Service
On headless Linux servers without a D-Bus keyring daemon, `agy` uses file fallback (`~/.gemini/antigravity-cli/antigravity-oauth-token`). Set `CLISWAP_AGY_STORAGE=file` (or `"agy_storage_mode": "file"` in `config.json`) if your system has no active Secret Service.

### Antigravity Desktop running during `--sync-desktop`
`cliswap` refuses to mutate Desktop SQLite/LevelDB files while Antigravity Desktop or `agy --hub` is open. Either switch CLI-only (default) or pass `--sync-desktop --close-desktop --relaunch`.
