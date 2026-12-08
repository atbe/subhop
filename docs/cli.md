# CLI Reference & Troubleshooting

Complete command, flag, environment variable, and troubleshooting guide for `subdub`.

---

## Global Flags

Global flags can be placed before the subcommand (and `--json`, `--no-color`, `--color` are also accepted after subcommand arguments):

| Flag | Description |
| --- | --- |
| `--json` | Emit structured JSON output suitable for scripts and tooling |
| `--no-color` | Disable ANSI colors (also enabled automatically when `NO_COLOR` is set) |
| `--color` | Force ANSI colors even when stdout is not a TTY |
| `-q`, `--quiet` | Suppress non-essential status lines |
| `-v`, `--version` | Print `subdub` version |
| `-h`, `--help` | Show CLI usage and examples |

---

## Account Commands

### `subdub status`

Show the active account per provider, normalized remaining quota headroom, 5h/weekly windows, and any health warnings (pending crash journal, wiped live token, keyring/file drift).

```sh
subdub status
subdub status --provider claude
subdub status --no-usage --json
```

Flags: `--provider <claude|agy>`, `--no-usage`, `--json`, `--no-color`, `--color`.

### `subdub list` (`ls`)

List all saved accounts with active marker (`*`), 1-based slot number, provider, alias, email/ID, plan/auth mode, 5h & weekly remaining %, reset countdowns, and account status (`ok`, `quarantined`, `disabled`, `stale`).

```sh
subdub list
subdub ls --provider agy --json
```

Flags: `--provider <claude|agy>`, `--no-usage`, `--json`, `--no-color`, `--color`.

### `subdub use` (`switch`)

Switch the active account for a provider. Targets resolve by exact ID, alias, email, 1-based slot number, unambiguous prefix, or `-` (toggle to the previous account). Switching to the already-active account is an idempotent no-op returning exit `0`.

When run on an interactive terminal without a target, `subdub use` opens a numbered picker showing normalized quota headroom for every saved account.

```sh
subdub use                                # interactive TTY picker
subdub use claude work                    # switch by provider + alias
subdub use personal@example.com           # unambiguous email across providers
subdub use claude -                       # toggle back to previous Claude account
subdub use agy paygo --dry-run            # preview without writing live files
subdub use agy main --sync-desktop --close-desktop --relaunch
```

Flags:
- `--provider <claude|agy>`: disambiguate target provider
- `--dry-run`: preview without mutating live credentials
- `--force`: quarantine unrecognized/corrupt live credentials into `backups/foreign-*.enc` and proceed
- `--sync-desktop`: (`agy`) also sync Antigravity Desktop profile state
- `--close-desktop`: (`agy`) stop running Desktop / `agy --hub` before syncing
- `--relaunch`: (`agy`) relaunch Desktop after syncing
- `--json`: structured JSON result

### `subdub add`

Adopt the currently logged-in `claude` or `agy` CLI session into the encrypted vault without re-authenticating.

```sh
subdub add --provider claude --alias work
subdub add --provider agy --alias main --json
```

Flags: `--provider <claude|agy>`, `--alias <name>`, `--json`.

### `subdub login`

Authenticate a new account in an isolated environment and store it in the vault.

```sh
subdub login --provider claude --alias personal
subdub login --provider agy --alias consumer --method native
subdub login --provider agy --gcp --project my-gcp-proj --region us --alias paygo
```

Flags:
- `--provider <claude|agy>`
- `--alias <name>`
- `--method <native|oauth>`: `native` (default) or PKCE `oauth`
- `--gcp`, `--project <id>`, `--region <global|us|eu>`: (`agy`) GCP PayGo profile options
- `--no-browser`: print auth URL instead of opening browser
- `--activate`: immediately activate the newly logged-in account
- `--json`

### `subdub remove` (`rm`)

Delete a saved account's vault snapshot, sidecars, and registry record. Does not revoke remote OAuth sessions.

```sh
subdub remove claude old-acct --yes
subdub rm agy paygo -y --json
```

Flags: `--provider <claude|agy>`, `-y`/`--yes` (required in non-TTY mode), `--json`.

### `subdub alias`

Assign or update a short alias for an existing account (alphanumeric, `-`, `_`; `-` alone is reserved for previous-account switching).

```sh
subdub alias claude work@example.com work
subdub alias agy acct_1a2b3c4d5e main
```

Flags: `--provider <claude|agy>`, `--json`.

### `subdub run`

Launch an isolated parallel Claude Code session using a dedicated `CLAUDE_CONFIG_DIR` under `<DataDir>/sessions/claude/<id>/` while preserving your default active session untouched. Forwards all arguments after `--` and returns the child exit code.

```sh
subdub run --provider claude personal -- -p "Summarize this module"
subdub run claude work --share-history=false -- --version
```

Flags: `--provider claude`, `--share-history` (default from `config.json`, `true`).

---

## Quota & Rotation Commands

### `subdub usage`

Display normalized remaining quota (`% left`, `0..100`) and reset countdowns. Reads from `usage-cache.json` by default; pass `--refresh` to fetch fresh readings under short-lived leases (`UsageCache`) with AIMD backoff and stale-on-error preservation.

```sh
subdub usage
subdub usage --provider agy --refresh
subdub usage --refresh --json
```

Flags: `--provider <claude|agy>`, `--refresh`, `--json`, `--no-color`, `--color`.

### `subdub rotate`

Select the highest-headroom eligible backup account (skipping disabled, quarantined, stale, and below-minimum accounts) when the active account falls at or below `--threshold` (or unconditionally with `--force`).

```sh
subdub rotate --provider claude --refresh
subdub rotate --provider agy --family gemini --min-remaining 20 --dry-run
subdub rotate --provider agy --family 3p --force --json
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

### `subdub init`

One-step onboarding: creates `config.json` (if missing), detects and adopts live `claude` and `agy` sessions, and runs a read-only `doctor` summary.

```sh
subdub init
subdub init --dry-run --json
```

### `subdub doctor`

Strictly read-only diagnostic audit covering vault permissions (`0700`/`0600`), symlink safety, pending crash journals, unresolved refresh intents, and provider-specific checks (keyring/file sync, bypass markers, token expiry, Desktop/Hub processes). Prints copy-paste remediation commands next to any `warn` or `fail` check. Exits `0` if no `fail` checks exist, `1` otherwise.

```sh
subdub doctor
subdub doctor --provider agy --json
```

### `subdub export` & `subdub import`

Create and restore portable, authenticated archives (`subdub-export:v1`, PBKDF2-HMAC-SHA256 600,000 iterations + AAD-bound AES-256-GCM). Passphrases are never accepted on the command line (`argv`).

```sh
# Export using a 0600 passphrase file or stdin
subdub export -o accounts.subdub --passphrase-file ~/.subdub-pass
cat ~/.subdub-pass | subdub export -o accounts.subdub --passphrase-stdin

# Import (merge by default, or --purge to replace all existing accounts)
SUBDUB_EXPORT_PASSPHRASE="..." subdub import accounts.subdub
subdub import accounts.subdub --purge --yes --passphrase-file ~/.subdub-pass
```

### `subdub backup`, `subdub restore`, `subdub rebuild`

```sh
subdub backup list --provider claude
subdub backup create --provider claude
subdub restore --provider claude --latest --yes
subdub rebuild                     # reconstruct registry.json from authoritative vault snapshots
subdub rebuild --recover-journal   # recover a pending crash journal then rebuild registry
```

### `subdub config`

```sh
subdub config
subdub config --init
subdub config --path
subdub config --json
```

### `subdub completion`

Generate shell completion scripts with dynamic completion of saved account aliases, emails, and provider names:

```sh
# Bash
eval "$(subdub completion bash)"

# Zsh
eval "$(subdub completion zsh)"

# Fish
subdub completion fish | source
```

### `subdub version`, `subdub upgrade` (`update`), `subdub verify`

```sh
subdub version --verbose --json
subdub upgrade --check
subdub upgrade
subdub verify
```

`subdub upgrade` detects Homebrew-managed installations (`/opt/homebrew/`, `/home/linuxbrew/`, `/usr/local/Cellar/`) and instructs you to run `brew upgrade subdub` instead of overwriting the Cellar binary.

---

## Environment Variables

| Variable | Effect |
| --- | --- |
| `SUBDUB_HOME` | Override vault directory (default: `~/.config/subdub` on Linux, `~/Library/Application Support/subdub` on macOS, `%APPDATA%\subdub` on Windows) |
| `NO_COLOR` | Disable ANSI colors when set |
| `SUBDUB_AGY_STORAGE` | Override Antigravity credential backend (`auto`, `file`, `keyring`) |
| `SUBDUB_EXPORT_PASSPHRASE` | Passphrase for non-interactive `export`/`import` |
| `SUBDUB_NO_UPDATE_CHECK` | Disable update checks (also honors `DO_NOT_TRACK`) |
| `SUBDUB_AGY_CLIENT_ID` / `SUBDUB_AGY_CLIENT_SECRET` | Optional override for Antigravity OAuth client discovery |
| `CLAUDE_CONFIG_DIR` / `CLAUDE_SECURESTORAGE_CONFIG_DIR` | Respected identically to Claude Code's native path resolution |

---

## Troubleshooting

### Pending crash journal reported by `status` or `doctor`
If power was lost or a process was `SIGKILL`ed mid-switch, `.journal.json` remains in `SUBDUB_HOME`. Run:
```sh
subdub rebuild --recover-journal
```
Recovery reconciles against the latest vault generation so it never reinstalls a spent refresh token.

### Quarantined account (`invalid_grant` or interrupted refresh)
When a single-use refresh token fails or crashes mid-POST (leaving a `.refresh-intent-<id>.json` marker), `subdub` quarantines the slot so `rotate` skips it and never loops on a spent grant. Re-authenticate cleanly:
```sh
subdub login --provider claude --alias <alias> --activate
```

### Antigravity keyring/file drift or headless Linux without Secret Service
On headless Linux servers without a D-Bus keyring daemon, `agy` uses file fallback (`~/.gemini/antigravity-cli/antigravity-oauth-token`). Set `SUBDUB_AGY_STORAGE=file` (or `"agy_storage_mode": "file"` in `config.json`) if your system has no active Secret Service.

### Antigravity Desktop running during `--sync-desktop`
`subdub` refuses to mutate Desktop SQLite/LevelDB files while Antigravity Desktop or `agy --hub` is open. Either switch CLI-only (default) or pass `--sync-desktop --close-desktop --relaunch`.
