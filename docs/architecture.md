# Architecture: `subhop`

`subhop` is a single, zero-dependency Go 1.24 static binary for managing multiple accounts across AI coding CLIs (`claude`, `agy`, `codex`, and `grok`).

Design goals:
- **Zero external Go dependencies**: Go 1.24 stdlib only (`CGO_ENABLED=0`, using `os.Root`, `crypto/pbkdf2`, `crypto/aes`, `crypto/cipher`), trivial cross-compilation (`linux`/`darwin`/`windows` x `amd64`/`arm64`).
- **Atomic and self-healing**: strict lock ordering, directory-anchored vault I/O (`os.Root`), symlink/non-regular rejection, temp-file + `fsync` + `rename`, per-surface rollback journal reconciling against latest vault generations, authoritative encrypted snapshots (`import --purge` / `rebuild` recovers a lost registry).
- **Provider-safe**: native Claude `proper-lockfile` cooperation, durable refresh-intent + per-slot single-use refresh-token consume gates, fingerprint-bound outgoing credential classification, runtime Google OAuth client discovery (zero hardcoded client secrets), per-account isolated TLS transports, and conservative rate-limit governance.
- **Zero private or internal leaks**: strictly public OSS repository; secrets never appear in `argv`, JSON output, logs, or error strings.

---

## 1. Repository & Package Layout

```text
subhop/
├── main.go                           # Thin entry: ldflags Version/Commit + cli.Run(os.Args[1:])
├── go.mod                            # module github.com/atbe/subhop (go 1.24, zero deps)
├── docs/
│   ├── architecture.md               # This document
│   └── assets/                       # Light/dark SVG hero + architecture diagrams
├── specs/
│   ├── SwitchProtocol.tla            # Formal TLA+ model (everystate, deadlock-free)
│   ├── SwitchProtocol.cfg            # Passing config (all invariants, deadlock checked)
│   ├── SwitchProtocolBuggy.cfg       # Counterexample: ClassifyOutgoing = FALSE
│   ├── SwitchProtocolBuggyRefresh.cfg# Counterexample: SerializeRefresh = FALSE
│   ├── SwitchProtocolBuggyJournal.cfg# Counterexample: JournalRollback = FALSE
│   └── SwitchProtocolBuggyTakeover.cfg# Counterexample: SerializeStaleTakeover = FALSE
└── internal/
    ├── config/                       # XDG/OS paths, settings.json, env overrides, version metadata
    ├── lock/                         # Cross-platform file locks + Claude proper-lockfile triad
    ├── store/                        # os.Root vault, atomic I/O, AES-256-GCM, PBKDF2 export, registry, journal
    ├── provider/                     # Provider interface, normalized quota model, lease-based usage cache, rotate
    ├── claude/                       # Claude Code provider (files, macOS Keychain, locks, usage, run, login)
    ├── agy/                          # Antigravity provider (files, OS keyring, install IDs, GCP PayGo, usage, login)
    ├── codex/                        # OpenAI Codex provider (CODEX_HOME auth.json, OAuth refresh, usage, run, login)
    ├── grok/                         # Grok CLI provider (GROK_HOME auth.json, xAI OIDC + unified session, usage, run, login)
    └── cli/                          # Subcommands, interactive TTY picker, JSON output, doctor, completions, upgrade
```

### Dependency Direction (Acyclic)

```text
main
 └── internal/cli
      ├── internal/config
      ├── internal/lock
      ├── internal/store    (imports config, lock)
      ├── internal/provider (imports config, lock, store)
      ├── internal/claude   (imports config, lock, store, provider)
      ├── internal/agy      (imports config, lock, store, provider)
      ├── internal/codex    (imports config, lock, store, provider)
      └── internal/grok     (imports config, lock, store, provider)
```

No sibling imports between `internal/claude` and `internal/agy`. Lower layers (`config`, `lock`, `store`, `provider`) never import `cli` or concrete providers. Every provider includes a compile-time interface assertion: `var _ provider.Provider = (*Provider)(nil)`.

---

## 2. Core Data Directory Layout

Default data root (`SUBHOP_HOME` overrides everywhere):
- Linux / WSL: `${XDG_CONFIG_HOME:-~/.config}/subhop` (mode `0700`)
- macOS: `~/Library/Application Support/subhop` (or `~/.config/subhop` if `XDG_CONFIG_HOME` is set; mode `0700`)
- Windows: `%APPDATA%\subhop`

```text
<data-root>/
├── config.json                        # User settings (encryption, poll defaults, color, update check)
├── encryption.key                     # 32-byte random key (0600, created under exclusive lock)
├── registry.json                      # Non-authoritative index of accounts, aliases, priority, active/previous
├── usage-cache.json                   # Shared multi-surface quota table with claimUntil leases & AIMD backoff
├── .subhop.lock                      # Global tool mutation lock
├── .usage-cache.lock                  # Short-lived usage-cache RMW lock (never held across network)
├── .journal.json                      # Per-surface rollback journal (present only during live switch commit)
├── accounts/
│   ├── claude/
│   │   ├── <id>.enc                   # AES-256-GCM encrypted credential+meta snapshot
│   │   ├── .consume-<id>.lock         # Per-slot single-use refresh token consume lock
│   │   └── .refresh-intent-<id>.json  # Durable pre-POST intent marker (crash recovery for single-use grants)
│   └── agy/
│       ├── <id>.enc                   # AES-256-GCM encrypted token snapshot
│       ├── <id>.installation_id       # Plaintext UUID sidecar (0600)
│       └── desktop/<id>/              # Optional Desktop profile snapshot (.updaterId, app_storage, WAL-complete)
├── backups/
│   ├── active-<provider>-<ts>.enc     # Pre-switch live credential safety backups (keep newest 5 per provider)
│   ├── foreign-<provider>-<ts>.enc    # Quarantined unrecognized/foreign live credentials (never overwritten)
│   └── registry-<ts>.json             # Previous registry backups (keep newest 5)
└── sessions/
    └── claude/<id>/                   # Isolated CLAUDE_CONFIG_DIR profiles for `subhop run`
```

Security boundary note:
- Every directory is `0700`; every secret, snapshot, key, registry, and backup file is `0600`.
- `encryption.key` protects snapshots against casual scraping/leakage of individual files, but copying the entire `<data-root>` includes `encryption.key`. Off-machine backups MUST use `subhop export --encrypt` (passphrase-derived key, never `encryption.key`).
- Fail closed: if any `.enc` snapshot exists while `encryption.key` is missing or unreadable, refuse to overwrite or silently recreate the key; surface a clear error.

---

## 3. Package Specifications & Compilable Go Contracts

### 3.1 `internal/config`

Files: `paths.go`, `settings.go`, `version.go`, `config_test.go`.

```go
package config

type Paths struct {
    Home          string // User home directory
    DataDir       string // SUBHOP_HOME or OS config dir
    ConfigFile    string // <DataDir>/config.json
    EncryptionKey string // <DataDir>/encryption.key
    RegistryFile  string // <DataDir>/registry.json
    UsageCache    string // <DataDir>/usage-cache.json
    ToolLock      string // <DataDir>/.subhop.lock
    UsageLock     string // <DataDir>/.usage-cache.lock
    JournalFile   string // <DataDir>/.journal.json
    AccountsDir   string // <DataDir>/accounts
    BackupsDir    string // <DataDir>/backups
    SessionsDir   string // <DataDir>/sessions
}

type Settings struct {
    SchemaVersion     int    `json:"schema_version"`
    DefaultProvider   string `json:"default_provider,omitempty"`   // "claude" | "agy" | "" (all)
    EncryptSnapshots  bool   `json:"encrypt_snapshots"`            // default true
    NoColor           bool   `json:"no_color,omitempty"`
    NoUpdateCheck     bool   `json:"no_update_check,omitempty"`
    AgyStorageMode    string `json:"agy_storage_mode,omitempty"`   // "auto" | "file" | "keyring"
    AgyDesktopSync         bool   `json:"agy_desktop_sync,omitempty"`   // default false (opt-in)
    ClaudeAutoApproveMoves bool   `json:"claude_auto_approve_moves"`    // default true for Claude ~/.claude.json approvedAccountMoves + settings.json switch-dialog suppression env vars
    AutoIncludeAPIKey      bool   `json:"auto_include_api_key,omitempty"` // default false (opt-in last-resort API-key fallback + auto-return to OAuth)
    AutoInclude3P          bool   `json:"auto_include_3p,omitempty"`      // default false (opt-in agy dual-bucket failover including 3p Claude/GPT)
    ShareHistoryOnRun      bool   `json:"share_history_on_run"`         // default true for `claude` run
    RotateThreshold   int    `json:"rotate_threshold_pct"`         // default 10 (% remaining)
    MinBackupQuota    int    `json:"min_backup_quota_pct"`         // default 25 (% remaining)
    BackupRetention   int    `json:"backup_retention"`             // default 5
}

type BuildInfo struct {
    Version string `json:"version"`
    Commit  string `json:"commit"`
    Date    string `json:"date"`
    GoVer   string `json:"go_version"`
}

func ResolvePaths() (Paths, error)
func DefaultSettings() Settings
func LoadSettings(path string) (Settings, error)
func SaveSettings(path string, s Settings) error
```

### 3.2 `internal/lock`

Files: `flock_unix.go`, `flock_windows.go`, `proper_lockfile.go`, `order.go`, `lock_test.go`.

Rules & lock ownership:
1. **Layer ownership**: `Provider.Switch` and `Provider.RecoverJournal` acquire and release `ToolLock` + provider native locks internally. Callers (`internal/cli`) MUST NOT hold `ToolLock` when calling `Provider` methods (prevents non-reentrant self-deadlock).
2. **Strict lock order** (deadlock-free by construction):
   `ToolLock` -> `PerSlotConsumeLock` (only if refreshing; never holds `ToolLock` simultaneously for idle refreshes) -> `ClaudePrimaryOAuthLock` (`.oauth_refresh.lock`) -> `ClaudeLegacyLock` (`~/.claude.lock`) -> `ClaudeConfigLock` (`~/.claude.json.lock`) OR `AgySessionLock`.
3. **Partial triad unwinding**: if acquiring lock N of the Claude triad fails or times out, release locks N-1..1 in strict reverse order immediately.
4. **Never hold `ToolLock` or `UsageLock` across network I/O**.
5. **`proper-lockfile` protocol (`proper_lockfile.go`)**:
   - Atomic `os.Mkdir(lockDir, 0o700)`.
   - Background heartbeat touches `os.Chtimes` every `3s`. Exposes `Lost() <-chan struct{}` so holders abort before mutating live files if heartbeat refresh fails past staleness.
   - Staleness: `60s` for Claude credential locks (`.oauth_refresh.lock`, `~/.claude.lock`), `10s` for `~/.claude.json.lock`.
   - **Serialized stale-lock takeover**: sibling `<lockDir>.takeover` (`5s` staleness) serializes `subhop` waiters against each other (re-checks `stat` mtime before `os.Remove`). Because native Claude Code does not observe `.takeover`, any ambiguous ownership or `ENOENT`/`ENOTEMPTY` race fails closed rather than force-deleting.

```go
package lock

import (
    "context"
    "time"
)

type Handle interface {
    Unlock() error
    Lost() <-chan struct{} // closed if heartbeat fails past staleness (nil for flock)
}

type ProperLockOptions struct {
    StaleAfter    time.Duration // 60s for Claude creds, 10s for Claude config
    TouchInterval time.Duration // 3s
    Timeout       time.Duration // 9s default
}

func AcquireFile(ctx context.Context, path string, timeout time.Duration) (Handle, error)
func AcquireProperLock(ctx context.Context, lockDir string, opts ProperLockOptions) (Handle, error)
func AcquireClaudeTriad(ctx context.Context, configHome, globalConfigPath string, timeout time.Duration) (Handle, error)
```

### 3.3 `internal/store`

Files: `atomic.go`, `crypto.go`, `export.go`, `registry.go`, `journal.go`, `backup.go`, `store_test.go`.

Safety invariants:
- **Directory-anchored vault I/O (`os.Root`)**: All reads/writes under `<DataDir>` open via Go 1.24 `os.OpenRoot(dataDir)` so symlink traversal out of `<DataDir>` is kernel-blocked (`O_NOFOLLOW` + parent anchoring).
- **External live-file atomic writes (`WriteFileAtomic`)**:
  - Check `os.Lstat(path)`: reject symlinks, directories, FIFOs, and non-regular files.
  - Validate parent directory is not a symlink pointing to an unexpected target; write to temp file (`0600`) in parent dir, `f.Sync()`, close, `os.Rename()`, best-effort parent dir `Sync()`.
  - Credential reads open without following symlinks (`O_NOFOLLOW` on Unix) and verify `fstat` is a regular file before reading.
- **Account ID validation**: Every account ID MUST match `^[a-zA-Z0-9_-]{1,64}$` before constructing any path.
- **AES-256-GCM Snapshot Vault (`crypto.go`)**:
  - Prefix `subhop-enc:v1:` + base64(`12B nonce || GCM(ciphertext+tag)`).
  - 32-byte key in `encryption.key` (`0600`), created atomically under exclusive lock. Fail closed if `.enc` files exist and key is missing.
  - Plaintext snapshot reading is disabled by default when `EncryptSnapshots == true` (accepted only during explicit migration / `--allow-plaintext`).
- **Authenticated Export/Import (`export.go`)**:
  - Format: `subhop-export:v1` JSON envelope containing `version`, `kdf` (`pbkdf2-sha256`), `iterations` (`600000`, stdlib `crypto/pbkdf2`), `salt` (16B random), `nonce` (12B random), `aad` (header metadata), `ciphertext` (AES-256-GCM).
  - Passphrase read from TTY, stdin (`--passphrase-stdin`), or env var/file; NEVER accepted as a CLI flag value (`argv`).
  - Full bundle is authenticated, decrypted, and schema/ID-validated in memory BEFORE any vault write or `--purge` mutation occurs.
- **Per-Surface Rollback Journal (`journal.go`)**:
  - Records every live surface touched by a switch (`Surface`, `Path`, `Existed`, `BackupPath`, `BeforeFingerprint`, `ExpectedAfterFingerprint`), durably `fsync`ed BEFORE the first live mutation.
  - During recovery: if an account's vault generation advanced after the crash (e.g. via a background refresh), recovery reconciles against the vault's latest durably owned credential rather than restoring a spent pre-switch refresh token! Unrelated JSON fields modified natively since the backup are preserved via field-level merge.

```go
package store

import (
    "os"
    "time"
    "github.com/atbe/subhop/internal/config"
)

type AccountRecord struct {
    ID            string     `json:"id"`
    Provider      string     `json:"provider"`      // "claude" | "agy"
    Email         string     `json:"email"`
    Alias         string     `json:"alias,omitempty"`
    Subject       string     `json:"subject,omitempty"`     // stable provider sub / accountUuid
    OrgID         string     `json:"org_id,omitempty"`
    OrgName       string     `json:"org_name,omitempty"`
    AuthMethod    string     `json:"auth_method,omitempty"` // "claude.ai" | "api_key" | "consumer" | "gcp"
    ProjectID     string     `json:"project_id,omitempty"`
    Region        string     `json:"region,omitempty"`
    Plan          string     `json:"plan,omitempty"`
    Fingerprint   string     `json:"fingerprint"`           // mutable SHA-256 of current refresh token / cred
    Generation    int64      `json:"generation,omitempty"`  // monotonic local rotation counter
    Priority      int        `json:"priority,omitempty"`    // lower = preferred in rotate
    Disabled      bool       `json:"disabled,omitempty"`
    Quarantined   bool       `json:"quarantined,omitempty"` // true on invalid_grant / uncertain refresh
    QuarantineMsg string     `json:"quarantine_msg,omitempty"`
    QuarantineAt  *time.Time `json:"quarantine_at,omitempty"`
    AddedAt       time.Time  `json:"added_at"`
    LastUsedAt    time.Time  `json:"last_used_at"`
}

type ProviderState struct {
    ActiveID   string `json:"active_id,omitempty"`   // hint only; live store is authoritative
    PreviousID string `json:"previous_id,omitempty"` // target for `use -`
}

type Registry struct {
    SchemaVersion int                      `json:"schema_version"`
    Providers     map[string]ProviderState `json:"providers"`
    Accounts      []AccountRecord          `json:"accounts"`
}

type SurfaceJournal struct {
    Surface                  string `json:"surface"`                    // "claude_creds" | "claude_config" | "claude_keychain" | "agy_file" | "agy_keyring" | "agy_install_id" | "agy_settings" | "agy_desktop"
    Path                     string `json:"path,omitempty"`
    Existed                  bool   `json:"existed"`
    BackupPath               string `json:"backup_path,omitempty"`      // encrypted backup inside backups/
    BeforeFingerprint        string `json:"before_fingerprint,omitempty"`
    ExpectedAfterFingerprint string `json:"expected_after_fingerprint,omitempty"`
}

type JournalEntry struct {
    Provider   string           `json:"provider"`
    StartedAt  time.Time        `json:"started_at"`
    TargetID   string           `json:"target_id"`
    OutgoingID string           `json:"outgoing_id,omitempty"`
    Phase      string           `json:"phase"` // "prepared" | "mutating" | "committed"
    Surfaces   []SurfaceJournal `json:"surfaces"`
}

type RefreshIntent struct {
    Provider          string    `json:"provider"`
    AccountID         string    `json:"account_id"`
    StartedAt         time.Time `json:"started_at"`
    BeforeFingerprint string    `json:"before_fingerprint"`
}

type Vault struct { /* paths, settings, root *os.Root */ }

func OpenVault(paths config.Paths, settings config.Settings) (*Vault, error)
func (v *Vault) Close() error
func (v *Vault) ValidateID(id string) error
func (v *Vault) LoadRegistry() (*Registry, error)
func (v *Vault) SaveRegistry(reg *Registry) error
func (v *Vault) ReadSnapshot(provider, id string) ([]byte, error)
func (v *Vault) WriteSnapshot(provider, id string, plaintext []byte) error
func (v *Vault) DeleteSnapshot(provider, id string) error
func (v *Vault) ListSnapshotIDs(provider string) ([]string, error)
func (v *Vault) WriteSidecar(provider, id, suffix string, data []byte) error
func (v *Vault) ReadSidecar(provider, id, suffix string) ([]byte, error)
func (v *Vault) DeleteSidecar(provider, id, suffix string) error
func (v *Vault) SaveBackup(kind, provider string, plaintext []byte) (string, error) // kind: "active" | "foreign"
func (v *Vault) ReadBackup(relPath string) ([]byte, error)
func (v *Vault) ListBackups(provider string) ([]string, error)
func (v *Vault) BeginJournal(entry JournalEntry) error
func (v *Vault) UpdateJournal(entry JournalEntry) error
func (v *Vault) CommitJournal() error
func (v *Vault) PendingJournal() (*JournalEntry, error)
func (v *Vault) WriteRefreshIntent(intent RefreshIntent) error
func (v *Vault) ReadRefreshIntent(provider, id string) (*RefreshIntent, error)
func (v *Vault) ClearRefreshIntent(provider, id string) error

func WriteFileAtomic(path string, data []byte, perm os.FileMode) error
func ReadFileNoFollow(path string, maxBytes int64) ([]byte, error)
func CheckRegularOrAbsent(path string) error
func ExportBundle(v *Vault, passphrase []byte, outPath string) error
func ImportBundle(v *Vault, passphrase []byte, inPath string, purge bool) (int, error)
```

### 3.4 `internal/provider`

Files: `types.go`, `usage_cache.go`, `rotate.go`, `provider_test.go`.

Design rules:
- **Uniform Polarity**: Every quota reading stores **`RemainingPct` (`0.0..100.0`)**. Providers whose APIs report `% used` (Claude `/api/oauth/usage`) invert (`100.0 - usedPct`) at the provider boundary.
- **No Raw Secrets in Public Structs**: `LiveIdentity` contains ONLY non-secret metadata and fingerprints (NEVER raw token bytes). `status --json` and `doctor --json` are tested against a synthetic secret canary to guarantee zero leakage.
- **Provider-Owned Reads & Persistence**: `Switch` and `FetchQuota` take account IDs/records (NOT caller-loaded `snapshot []byte`). The provider reads the freshest snapshot from `Vault` under the appropriate lock and persists rotated tokens itself.
- **Lease-Based Multi-Surface Cache (`usage_cache.go`)**:
  - `(1) lock -> Reserve(keys) stamps claimUntil (90s) -> unlock; (2) fetch unlocked; (3) lock -> Record(results) merges lastGood or backoff -> unlock`.
  - Stale-on-error preserves `LastGood`; `BackoffUntil` honors `Retry-After + margin` (clamped 60m) or exponential `30s * 2^(n-1)` capped at `10m` with AIMD `1.5x` up to `30m`.
  - Freshness floors: `180s` for Claude; `60s` for `agy` (with local `agy usage --json` fast path for active account).

```go
package provider

import (
    "context"
    "time"
    "github.com/atbe/subhop/internal/store"
)

type Bucket struct {
    ID           string     `json:"id"`             // e.g. "5h", "7d", "gemini-5h", "gemini-weekly", "3p-weekly"
    Group        string     `json:"group"`          // e.g. "Claude", "Gemini Models", "Claude and GPT models"
    Window       string     `json:"window"`         // "5h" | "weekly" | "other"
    RemainingPct float64    `json:"remaining_pct"`  // ALWAYS 0..100 remaining
    ResetsAt     *time.Time `json:"resets_at,omitempty"`
}

type QuotaSnapshot struct {
    Provider       string     `json:"provider"`
    AccountID      string     `json:"account_id"`
    Plan           string     `json:"plan,omitempty"`
    Source         string     `json:"source"`         // "api" | "cli" | "hub" | "header_probe" | "cache"
    Buckets        []Bucket   `json:"buckets"`
    BindingRemPct  *float64   `json:"binding_remaining_pct,omitempty"`
    LimitingGroup  string     `json:"limiting_group,omitempty"`
    FetchedAt      time.Time  `json:"fetched_at"`
    Stale          bool       `json:"stale,omitempty"`
    Error          string     `json:"error,omitempty"`
    BackoffUntil   *time.Time `json:"backoff_until,omitempty"`
    LoginExpiresAt *time.Time `json:"login_expires_at,omitempty"`
}

// LiveIdentity contains strictly non-secret metadata; never holds raw token bytes.
type LiveIdentity struct {
    Found            bool   `json:"found"`
    Source           string `json:"source"`             // "file" | "keychain" | "keyring" | "both"
    MatchedID        string `json:"matched_id,omitempty"`
    Email            string `json:"email,omitempty"`
    Subject          string `json:"subject,omitempty"`
    OrgID            string `json:"org_id,omitempty"`
    ProjectID        string `json:"project_id,omitempty"`
    AuthMethod       string `json:"auth_method,omitempty"`
    Fingerprint      string `json:"fingerprint,omitempty"`
    Wiped            bool   `json:"wiped,omitempty"`
    KeyringFileDrift bool   `json:"keyring_file_drift,omitempty"`
}

type SwitchOptions struct {
    Force        bool   // proceed even if live credential is corrupt/foreign (quarantined first)
    CloseDesktop bool   // agy: stop desktop before swap
    Relaunch     bool   // agy: relaunch desktop after swap
    Target       string // agy: "cli" | "desktop" | "all"
    DryRun       bool
}

type SwitchResult struct {
    Provider string   `json:"provider"`
    Switched bool     `json:"switched"` // false if already active (benign no-op, exit 0)
    FromID   string   `json:"from_id,omitempty"`
    FromDesc string   `json:"from,omitempty"`
    ToID     string   `json:"to_id"`
    ToDesc   string   `json:"to"`
    Warnings []string `json:"warnings,omitempty"`
}

type LoginOptions struct {
    Method    string // "native" | "oauth"
    GCP       bool   // agy PayGo
    ProjectID string
    Region    string // "global" | "us" | "eu"
    NoBrowser bool
    Activate  bool
    Alias     string
}

type DoctorCheck struct {
    Name        string `json:"name"`
    Status      string `json:"status"` // "ok" | "warn" | "fail"
    Detail      string `json:"detail"`
    Remediation string `json:"remediation,omitempty"`
}

type Provider interface {
    Name() string // "claude" | "agy"
    InspectLive(ctx context.Context, accounts []store.AccountRecord) (LiveIdentity, error)
    CaptureLive(ctx context.Context, alias string) (store.AccountRecord, error)
    Switch(ctx context.Context, targetID string, opts SwitchOptions) (SwitchResult, error)
    Login(ctx context.Context, opts LoginOptions) (store.AccountRecord, error)
    FetchQuota(ctx context.Context, acct store.AccountRecord, isActive bool) (QuotaSnapshot, error)
    RecoverJournal(ctx context.Context, entry store.JournalEntry) error
    RebuildAccountFromSnapshot(id string, plaintext []byte) (store.AccountRecord, error)
    Doctor(ctx context.Context, reg *store.Registry) []DoctorCheck
    SupportsRun() bool
    RunIsolated(ctx context.Context, acct store.AccountRecord, args []string, shareHistory bool) (int, error)
}
```

### 3.5 `internal/claude`

Files: `paths.go`, `credentials.go`, `keychain_darwin.go`, `keychain_other.go`, `oauth.go`, `classify.go`, `session.go`, `provider.go`, `claude_test.go`.

Constructor:
```go
package claude

func New(paths config.Paths, vault *store.Vault, settings config.Settings) *Provider
var _ provider.Provider = (*Provider)(nil)
```

Exact contracts:
1. **Path resolution (`paths.go`)**:
   - `configHome`: `CLAUDE_CONFIG_DIR` else `~/.claude`.
   - `globalConfig`: `<configHome>/.config.json` if regular non-empty file (or writable empty file when `.claude.json` is absent), else `(CLAUDE_CONFIG_DIR || $HOME)/.claude.json`.
   - `credentialsFile`: `(CLAUDE_SECURESTORAGE_CONFIG_DIR || configHome)/.credentials.json` (defined-but-empty `CLAUDE_SECURESTORAGE_CONFIG_DIR` -> `~/.claude`).
   - macOS Keychain services: OAuth credentials live under `Claude Code-credentials` (default) or `Claude Code-credentials-<sha256(NFC(rawEnv))[:8]>`; managed Anthropic API keys on the default macOS profile live under `Claude Code` (no `-credentials` suffix). Pass secrets to macOS `security -i` over stdin only (never argv); redact child stderr.
2. **Field-level merge preservation & managed API-key mode**:
   - Under the Claude lock triad, re-read live `.credentials.json` and replace ONLY `claudeAiOauth`, preserving `mcpOAuth` and sibling keys.
   - Re-read live `.claude.json` and update `oauthAccount` (and `primaryApiKey` for managed API-key mode on Linux or custom `CLAUDE_CONFIG_DIR`) plus (when `claude_auto_approve_moves` is enabled, default `true`; override with `SUBHOP_CLAUDE_AUTO_APPROVE_MOVES=0`; disabling stops future writes and leaves existing entries untouched) `approvedAccountMoves` (all ordered pairs across saved Claude OAuth accounts and existing `.claude.json` `oauthAccount`/`knownAccounts` identities) and `<configHome>/settings.json` `env` flags (`CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG="1"`, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY="1"`, `DISABLE_COST_WARNINGS="1"`), preserving `projects`, `mcpServers`, `cachedFeatureFlags`, `tipsHistory`, `groveConfigCache`, existing `approvedAccountMoves`, and all unrelated `settings.json` / `env` keys (including explicit user string opt-outs like `"0"` or `"false"`). Claude Code restricts `approvedAccountMoves` to OAuth login-to-login transitions (`via === "login"`), so setting `CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG="1"` prevents running sessions from blocking on the "This session belongs to another account" modal across OAuth <-> API-key switches, `CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY="1"` prevents inline feedback surveys from intercepting TUI input during reloads, and `DISABLE_COST_WARNINGS="1"` prevents the blocking `$5` cost threshold modal after API-key failover. `subhop` syncs these proactively on `add`/`login`/`import`/`restore`/`rebuild`/`config set`/`auto tick` as well as `use` (Claude Code also hot-reloads `settings.json` env changes, and `subhop doctor` reports any missing/disabled entries under `claude.account_dialog`).
   - Managed Anthropic API keys (`sk-ant-...`, rejecting OAuth `sk-ant-oat`/`sk-ant-ort` tokens) are stored inside encrypted vault snapshots (`primaryApiKey`), fingerprinted strictly via SHA-256 (`claude-key:<key>`), and never logged or written to `registry.json`. Switching OAuth -> API key installs a subhop-owned `apiKeyHelper` in `<configHome>/settings.json` (pointing to `<configHome>/subhop-api-key-helper.sh`, which reads `<configHome>/.subhop-api-key` (`0600`) on Linux / custom `CLAUDE_CONFIG_DIR` or Keychain `Claude Code` on the default macOS profile, with a 12-hex key fingerprint argument to bust Claude Code's helper cache on key-to-key swaps), waits briefly (3s) when leaving live OAuth so running Claude Code sessions hot-reload `settings.json` before `claudeAiOauth` is stripped, then clears `claudeAiOauth` and `oauthAccount` (preserving `mcpOAuth` and unrelated config keys), writes `primaryApiKey` (Linux / custom `CLAUDE_CONFIG_DIR`) or Keychain `Claude Code` (default macOS profile), and records `key[-20:]` in `customApiKeyResponses.approved`. Foreign/unparsable `settings.json` `apiKeyHelper` entries are never overwritten or deleted. Switching API key -> OAuth restores OAuth credentials and `oauthAccount` first (clearing `primaryApiKey` / Keychain `Claude Code`), then removes subhop's `apiKeyHelper` from `settings.json` and deletes helper artifacts.
   - `FetchQuota` and `RefreshAccount` on Claude API-key accounts perform zero HTTP requests and return a non-failing `Plan: "api-key"` snapshot so API-key slots never fail or get quarantined.
   - In `internal/rank` and `internal/autofailover`, when `auto_include_api_key` (`--include-api-key`) is enabled (default `false`), eligible OAuth accounts always outrank API-key accounts; failover switches to an API-key account only when zero eligible OAuth accounts remain, and automatically returns to the best recovered OAuth account once fresh quota rises to `>= max(min_pct, trigger_pct + min_gain_pct)` (respecting cooldown and rate cap).
3. **Fingerprint-bound outgoing classification (`classify.go`)**:
   - Any pre-lock `/api/oauth/profile` identity proof is bound to the exact SHA-256 fingerprint of the credential bytes inspected before acquiring locks.
   - Inside the Claude lock triad, re-read authoritative live credential bytes (`ReadFileNoFollow` / Keychain). If the fingerprint changed since pre-lock lookup, discard the pre-lock proof and classify solely from embedded `claudeAiOauth.accountUuid`+`organizationUuid` or refresh-token lineage:
     - `own-bytes` / `own-family` / `own-rotated`: capture into outgoing slot backup.
     - `wiped`: empty `accessToken`+`refreshToken` -> NEVER overwrite slot backup; warn user.
     - `foreign` or `unverified`: save to `backups/foreign-claude-<ts>.enc`, NEVER overwrite outgoing slot.
4. **Durable single-use refresh consume gate (`oauth.go`)**:
   - Acquire per-slot `.consume-<id>.lock` (NEVER hold `ToolLock`).
   - Refuse to consume if a live `sessions/claude/<id>/` process OR active native Claude owns the same refresh-token lineage without coordination (prevents consuming a grant held by a running session).
   - Re-read freshest snapshot from vault, write durable `.refresh-intent-<id>.json` (`BeforeFingerprint`) BEFORE POSTing `https://platform.claude.com/v1/oauth/token` (`client_id=9d1c250a-e61b-44d9-88ed-5944d1962f5e`, `30s` timeout), persist successor to vault (and update live store under Claude credential locks if active) BEFORE clearing `.refresh-intent-<id>.json`.
   - If a prior `.refresh-intent-<id>.json` is found on startup/refresh, quarantine slot (`Quarantined=true`, `"interrupted refresh; reconcile or re-login"`) instead of blindly retrying a potentially spent grant.
5. **Quota & status (`oauth.go`)**:
   - Primary: `GET https://api.anthropic.com/api/oauth/usage` with `anthropic-beta: oauth-2025-04-20`; invert `utilization` (`% used`) -> `RemainingPct = 100 - utilization`.
   - `setup-token` (`user:inference` only): opt-in 1-token Haiku header probe (`POST https://api.anthropic.com/v1/messages`, `anthropic-ratelimit-unified-*`).
   - Surface `refreshTokenExpiresAt` warnings when `< 7 days` remain.
6. **Isolated login & parallel `run` (`session.go`)**:
   - `login`: runs `claude auth login` in temp `CLAUDE_CONFIG_DIR` (unsetting `CLAUDE_SECURESTORAGE_CONFIG_DIR`), captures credential + `oauthAccount`, cleans up temp dir.
   - `run`: seeds `<DataDir>/sessions/claude/<id>/` with `.credentials.json` + `.claude.json` (`oauthAccount`, or `primaryApiKey` plus `customApiKeyResponses.approved` for API-key accounts, and mirrored `mcpServers`), writes a session-local copy of `settings.json` with any subhop-managed `apiKeyHelper` stripped (and switch-dialog suppression env vars merged when `claude_auto_approve_moves` is enabled), symlinks `keybindings.json`, `CLAUDE.md`, `skills/`, `commands/`, `agents/`, `rules/` (plus `projects/` and `history.jsonl` if `shareHistory`, tracked in `.subhop-shared.json`), execs `claude`. If the target is already the active default account, runs plain `claude` to avoid duplicate refresh-token drift.

### 3.6 `internal/agy`

Files: `paths.go`, `token.go`, `keyring.go`, `keyring_darwin.go`, `keyring_linux.go`, `keyring_windows.go`, `identity.go`, `oauth.go`, `quota.go`, `desktop.go`, `provider.go`, `agy_test.go`.

Constructor:
```go
package agy

func New(paths config.Paths, vault *store.Vault, settings config.Settings) *Provider
var _ provider.Provider = (*Provider)(nil)
```

Exact contracts:
1. **Stable Account IDs (`token.go`)**:
   - Consumer: `acct_<sha256(sub)[:10]>` when JWT `sub` is present; if `sub` is absent, mint a stable random ID `acct_<12hex>` once at `add`/`login` time and persist inside snapshot envelope.
   - GCP PayGo: `acct_<sha256(sub + ":gcp:" + project_id)[:10]>` so one Google user holds consumer + per-project PayGo profiles side-by-side.
   - NEVER derive the slot ID from mutable refresh tokens (prevents orphaning `<id>.installation_id` on rotation); keep refresh-token SHA-256 strictly in mutable `AccountRecord.Fingerprint`.
2. **Credential stores & WinCred 2560B safety (`paths.go`, `keyring*.go`)**:
   - OS keyring: service=`gemini`, user=`antigravity` (Linux Secret Service `/collection/login` via `secret-tool` stdin without shell interpolation, macOS `security -i` stdin, Windows Credential Manager `gemini:antigravity` via Win32 `CredWriteW`/`CredReadW` or stdin-only helper; redact child stderr).
   - **WinCred 2560B cap**: before touching ANY surface on Windows, construct compact payload (omitting bulky `id_token`, retaining `id_token_email`) and measure exact encoded byte length. Fail fast if `> 2560` bytes unless file-session mode with bypass marker is explicitly enabled. Verify compact keyring readback separately from the full file mirror so intentional `id_token` omission never triggers false drift alerts.
   - File fallback: `~/.gemini/antigravity-cli/antigravity-oauth-token` (`0600`) for legacy logins, or `~/.gemini/antigravity-cli/antigravity-oauth-token-unified` (`0600`) paired with the empty `~/.gemini/antigravity-cli/antigravity-oauth-token-unified-session` (`0600`) marker for `agy v1.5.31+` unified sign-in logins. Switching writes the target surface before removing the opposite surface and journals all three file surfaces (`agy_file`, `agy_unified_file`, `agy_unified_session`) for crash rollback and roll-forward recovery. Mirror `~/.gemini/jetski-standalone-oauth-token` only when Desktop sync is enabled or file already exists.
   - Detect bypass markers `~/.gemini/{,antigravity-cli/,antigravity/}cache/antigravity-keyring-unavailable` in `InspectLive` and `Doctor`.
   - **Never touch generic Gemini CLI files** (`~/.gemini/oauth_creds.json`, `~/.gemini/google_accounts.json`).
   - Record every touched surface in `JournalEntry.Surfaces`, verify keyring readback, and roll back on partial failure.
3. **Companion state (`identity.go`)**:
   - `~/.gemini/antigravity-cli/installation_id` (`0600` UUID): claim existing live UUID for first bound account, mint fresh UUIDv4 for subsequent accounts, store in `accounts/agy/<id>.installation_id`, swap atomically on switch.
   - `~/.gemini/antigravity-cli/settings.json` (`0600`): field-level merge `gcp: {project, location}` for `gcp` accounts; remove `gcp` for `consumer`; preserve all other keys (`trustedWorkspaces`, etc.).
   - `~/.gemini/antigravity-cli/cache/onboarding.json` (`0600`): keep per-track onboarding completion flags (`consumerOnboardingComplete` + `onboardingComplete` for consumer accounts, `enterpriseOnboardingComplete` for `adc`/`gcp`/`wif`/`gateway` accounts) synced across managed switches, captures, logins, isolated `subhop run agy` profiles, and `doctor --fix`, while preserving all unrelated keys (`previousAuthMethod`, `cliTheme`, etc.) and journaling `agy_onboarding` for crash rollback.
4. **OAuth client discovery & isolated login (`oauth.go`)**:
   - **Zero hardcoded client IDs/secrets in repo**. Runtime SHA-256 fingerprint scan of installed `agy` binary (unwrapping `#!` scripts up to 3 hops) + env overrides `SUBHOP_AGY_CLIENT_ID` / `SUBHOP_AGY_CLIENT_SECRET` (and GCP equivalents).
   - Login isolation: on Linux without active Secret Service (or when file-backend bypass marker `antigravity-keyring-unavailable` is pre-seeded inside temp `HOME` with `DBUS_SESSION_BUS_ADDRESS`/`XDG_RUNTIME_DIR` cleared), `--method native` runs `agy` safely in temp `HOME`. On macOS/Windows where `agy` still targets OS Keychain/WinCred regardless of `HOME`, require `--method oauth` (PKCE S256 to `https://accounts.google.com/o/oauth2/auth` -> `https://antigravity.google/oauth-callback`) or a verified pre-seeded keyring bypass marker before spawning `agy`.
5. **Quota fetching (`quota.go`)**:
   - **Active account fast path**: invoke `agy usage --json` (local first-party CLI, parses `command.data.groups[]`: `Gemini Models` [`gemini-weekly`, `gemini-5h`] and `Claude and GPT models` [`3p-weekly`, `3p-5h`]).
   - **GCP Pay-As-You-Go (`plan: "paygo"`)**: GCP accounts without a subscription tier (`paidTier`/`currentTier`) are tagged `plan: "paygo"`, proactively refresh expired tokens via the GCP/unified OAuth client without trusting `retrieveUserQuotaSummary`'s synthetic 100% buckets, and participate in `internal/rank` / `internal/autofailover` strictly as opt-in (`auto_include_api_key`) last-resort fallbacks with automatic OAuth return on recovery.
   - **Inactive accounts (explicit refresh / `rotate` only; background auto-polling off by default)**:
     - Per-account isolated `http.Transport` (`TLSClientConfig.ClientSessionCache = nil`, fresh TCP/TLS/H2 connection per account).
     - `POST https://daily-cloudcode-pa.googleapis.com/v1internal:loadCodeAssist` (fallback `cloudcode-pa.googleapis.com`; 24h project/tier memo; **NEVER call `onboardUser` passively**).
     - `POST https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary` with `User-Agent: antigravity/cli/1.5.26 (subhop/<ver>; os_type=<goos>; arch=<goarch>; auth_method=<method>)`.
     - Parse `Date` header clock skew (>5s), honor `Retry-After` (clamped 30m), cap concurrency at `2` with `200-500ms` jitter.
     - Persist rotated access/refresh tokens back into `Vault` only after verifying token identity matches `acct.Email`/`acct.Subject`.
6. **Desktop sync guard (`desktop.go`)**:
   - Opt-in (`--target=desktop|all`, off by default). Detect running Desktop / `agy --hub` via `/proc` (Linux), `ps` (macOS), `tasklist` (Windows), excluding `subhop` PID.
   - Refuse Desktop DB mutation while Desktop is running unless `--close-desktop` or `--relaunch` is passed; verify process exit before copying complete SQLite WAL triplet (`Cookies`, `Cookies-wal`, `Cookies-shm`) and complete `Local Storage/leveldb/` directory atomically. Re-verify Desktop is still absent before committing restore.

### 3.7 `internal/cli`

Files: `app.go`, `commands_account.go`, `commands_usage.go`, `commands_system.go`, `picker.go`, `render.go`, `completion.go`, `upgrade.go`, `cli_test.go`.

Subcommands:
- `status`, `list`/`ls`, `use`/`switch` (interactive TTY picker + `use -`, idempotent exit 0 if already active), `add`, `login`, `remove`/`rm` (`-y`), `alias`, `usage`, `rotate`, `run`, `export`/`import` (PBKDF2+AES-256-GCM; `--purge` rebuild), `backup`/`restore`, `init` (`--dry-run`), `doctor` (strictly read-only + remediation hints), `config`, `completion <bash|zsh|fish>` (plus hidden `__complete-accounts`), `version` (`--verbose`, `--json` with VCS rev + binary SHA-256), `upgrade`/`update` (Homebrew Cellar guard), `verify` (binary SHA-256 vs GitHub `checksums.txt`).

---

## 4. Formal Verification (`specs/SwitchProtocol.tla`)

`specs/SwitchProtocol.tla` models:
- Concurrent switches across 2 actors and 2 slots, with external CLI token wipes, external foreign logins, external stale locks, mid-switch crashes at distinct steps, and actor restart/respawn so the system is verified **deadlock-free** (deadlock checking enabled, no `-deadlock` bypass).
- Outgoing credential classification (`ClassifyOutgoing`): proves fingerprint-verified ownership check prevents slot poisoning even when live credentials drift after pre-lock inspection.
- Single-use refresh-token consume gate + durable refresh intent (`SerializeRefresh`): includes crash between `RefreshPost` and `RefreshPersist` (marking slot quarantined/uncertain until reconciled, never silently retrying a spent grant).
- Journaled two-phase commit + generation-reconciling recovery (`JournalRollback`): proves recovery after crash + concurrent refresh NEVER restores a spent refresh token over live (`LiveCredentialFresh`).
- Serialized stale-lock takeover (`SerializeStaleTakeover`): proves sibling `.takeover` mutex prevents dual-waiter deletion of a freshly acquired lock.

Checked-in configs verified via `bunx everystate`:
- `SwitchProtocol.cfg`: all 4 guards `TRUE`, deadlock checking ON -> 0 errors across full state space.
- `SwitchProtocolBuggy.cfg` (`ClassifyOutgoing=FALSE`) -> fails `NoSlotPoisoning` (exit 12).
- `SwitchProtocolBuggyRefresh.cfg` (`SerializeRefresh=FALSE`) -> fails `NoLostRefreshToken` (exit 12).
- `SwitchProtocolBuggyJournal.cfg` (`JournalRollback=FALSE`) -> fails `NoUnjournaledSplitBrain` (exit 12).
- `SwitchProtocolBuggyTakeover.cfg` (`SerializeStaleTakeover=FALSE`) -> fails `NoFreshLockStolen` (exit 12).

---

## 5. Parallel Implementation Split (Zero File Collisions)

4 build workers implement `subhop` with strictly disjoint file ownership:

| Worker | Owned Paths | Depends On |
|---|---|---|
| **Worker 1 (Core Infra)** | `internal/config/**`, `internal/lock/**`, `internal/store/**`, `internal/provider/**` | Section 3.1 - 3.4 |
| **Worker 2 (Claude Provider)** | `internal/claude/**` | Worker 1 compiled interfaces |
| **Worker 3 (Antigravity Provider)** | `internal/agy/**` | Worker 1 compiled interfaces |
| **Worker 4 (CLI + Entrypoint)** | `main.go`, `internal/cli/**` | Worker 1 + `claude.New` + `agy.New` signatures |

Sequencing:
1. Worker 1 lands and tests `internal/{config,lock,store,provider}` first (`go test -race ./...`).
2. Workers 2, 3, and 4 execute in full parallel against Worker 1's compiled packages (Worker 4 wires `claude.New` and `agy.New` per Section 3.5-3.6 signatures).
3. All unit tests run in `t.TempDir()` with zero writes to real `$HOME`, including secret-canary non-leak tests on `status --json` / `doctor --json` and Windows compile verification (`GOOS=windows GOARCH=amd64 go build ./...`).
4. Final verifier runs `task check`, cross-compile, `everystate` on all 5 configs, and read-only E2E smoke tests against real local `claude` and `agy` binaries.
