package provider

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/store"
)

// Bucket represents a single canonical quota window for an account.
// RemainingPct is ALWAYS remaining percentage in [0, 100].
type Bucket struct {
	ID           string     `json:"id"`
	Group        string     `json:"group"`
	Window       string     `json:"window"` // "5h" | "weekly" | "other"
	RemainingPct float64    `json:"remaining_pct"`
	ResetsAt     *time.Time `json:"resets_at,omitempty"`
}

// QuotaSnapshot holds normalized quota readings for a single account.
type QuotaSnapshot struct {
	Provider       string     `json:"provider"`
	AccountID      string     `json:"account_id"`
	Plan           string     `json:"plan,omitempty"`
	Source         string     `json:"source"` // "api" | "cli" | "hub" | "header_probe" | "cache"
	Buckets        []Bucket   `json:"buckets"`
	BindingRemPct  *float64   `json:"binding_remaining_pct,omitempty"`
	LimitingGroup  string     `json:"limiting_group,omitempty"`
	FetchedAt      time.Time  `json:"fetched_at"`
	Stale          bool       `json:"stale,omitempty"`
	Error          string     `json:"error,omitempty"`
	BackoffUntil   *time.Time `json:"backoff_until,omitempty"`
	LoginExpiresAt *time.Time `json:"login_expires_at,omitempty"`
}

// LiveIdentity contains strictly non-secret metadata for the currently active
// live credential. It intentionally holds NO raw token or secret bytes.
type LiveIdentity struct {
	Found            bool   `json:"found"`
	Source           string `json:"source"` // "file" | "keychain" | "keyring" | "both"
	MatchedID        string `json:"matched_id,omitempty"`
	Email            string `json:"email,omitempty"`
	Subject          string `json:"subject,omitempty"`
	OrgID            string `json:"org_id,omitempty"`
	ProjectID        string `json:"project_id,omitempty"`
	AuthMethod       string `json:"auth_method,omitempty"`
	Fingerprint      string `json:"fingerprint,omitempty"`
	Wiped            bool   `json:"wiped,omitempty"`
	Corrupt          bool   `json:"corrupt,omitempty"`
	KeyringFileDrift bool   `json:"keyring_file_drift,omitempty"`
}

// Slot combines an AccountRecord with its active state and optional quota reading.
type Slot struct {
	Number int                 `json:"number"`
	Record store.AccountRecord `json:"record"`
	Active bool                `json:"active"`
	Quota  *QuotaSnapshot      `json:"quota,omitempty"`
}

// SwitchOptions configures account switching behavior.
type SwitchOptions struct {
	Force               bool
	CloseDesktop        bool
	Relaunch            bool
	Target              string // agy: "cli" | "desktop" | "all"
	DryRun              bool
	SkipDisabled        bool   // reject accounts disabled concurrently under lock (used by best/rotate)
	ExpectVaultActiveID string // if non-empty, abort as no-op under lock unless registry active_id matches
	ExpectLiveID        string // if non-empty, abort as no-op under lock unless live token matches
}

// SwitchResult reports the outcome of a switch operation.
type SwitchResult struct {
	Provider string   `json:"provider"`
	Switched bool     `json:"switched"` // false if already active (benign no-op, exit 0)
	FromID   string   `json:"from_id,omitempty"`
	FromDesc string   `json:"from,omitempty"`
	ToID     string   `json:"to_id"`
	ToDesc   string   `json:"to"`
	Warnings []string `json:"warnings,omitempty"`
}

// LoginOptions configures isolated account login.
type LoginOptions struct {
	Method    string // "native" | "oauth"
	GCP       bool
	ProjectID string
	Region    string // "global" | "us" | "eu"
	NoBrowser bool
	Activate  bool
	Alias     string
}

// DoctorCheck represents a single read-only diagnostic check result.
type DoctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"` // "ok" | "warn" | "fail"
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// Provider is implemented by each supported CLI provider (claude, agy, ...).
type Provider interface {
	Name() string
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

// RunOptions configures managed isolated session execution and handoff behavior.
type RunOptions struct {
	Args               []string
	ShareHistory       bool
	FollowActive       bool   // Observe registry ActivationGen on clean exit and hand off to new active account.
	CrossAccountResume bool   // Explicit opt-in to pass --resume <id> across distinct accounts.
	ResumeID           string // Optional explicit conversation ID to resume and track across handoffs.
}

// ManagedRunner is optionally implemented by providers that support isolated
// session execution with generation-aware handoff.
type ManagedRunner interface {
	Run(ctx context.Context, acct store.AccountRecord, opts RunOptions) (int, error)
}

// ForceQuotaFetcher is optionally implemented by providers that manage their own
// UsageCache leases and support bypassing freshness/backoff floors on explicit refresh.
type ForceQuotaFetcher interface {
	FetchQuotaWithForce(ctx context.Context, acct store.AccountRecord, isActive, force bool) (QuotaSnapshot, error)
}

// DoctorPermissionTarget describes a local file or directory whose Unix permissions
// can be safely tightened to Mode by `subhop doctor --fix`.
type DoctorPermissionTarget struct {
	Path  string
	Mode  os.FileMode
	IsDir bool
}

// DoctorLockTarget describes a local lock file or directory eligible for stale cleanup
// by `subhop doctor --fix`.
type DoctorLockTarget struct {
	Path       string
	StaleAfter time.Duration
	IsDir      bool
}

// DoctorFixProvider is optionally implemented by providers that expose deterministic
// local repair targets and false-quarantine reconciliation for `subhop doctor --fix`.
type DoctorFixProvider interface {
	DoctorPermissionTargets() []DoctorPermissionTarget
	DoctorLockTargets() []DoctorLockTarget
	ReconcileQuarantinedLive(ctx context.Context, accountID string) (bool, error)
}

// DoctorReadOnlyProvider is optionally implemented by providers whose Doctor() may
// auto-reconcile state, allowing `doctor --fix --dry-run` to stay strictly read-only.
type DoctorReadOnlyProvider interface {
	DoctorReadOnly(ctx context.Context, reg *store.Registry) []DoctorCheck
}

// AccountSyncProvider is optionally implemented by providers that synchronize
// local CLI configuration (for example, Claude Code approvedAccountMoves or
// Antigravity cache/onboarding.json) after vault accounts are imported, restored, or rebuilt.
type AccountSyncProvider interface {
	SyncLocalConfig(ctx context.Context) error
}

// DoctorLocalConfigProvider is optionally implemented by AccountSyncProvider
// implementations that allow `subhop doctor --fix` to preview (--dry-run) and
// repair missing local CLI config state.
type DoctorLocalConfigProvider interface {
	AccountSyncProvider
	NeedsLocalConfigSync(ctx context.Context) (bool, string)
}

// APIKeyAdder is optionally implemented by providers that support storing
// managed API-key accounts directly in the encrypted vault.
type APIKeyAdder interface {
	AddAPIKey(ctx context.Context, apiKey, alias string) (store.AccountRecord, error)
}

// Registry holds registered Provider implementations keyed by name.
type Registry struct {
	providers map[string]Provider
}

// NewRegistry constructs a Provider Registry from the given implementations.
func NewRegistry(ps ...Provider) *Registry {
	r := &Registry{providers: make(map[string]Provider, len(ps))}
	for _, p := range ps {
		if p != nil {
			r.providers[p.Name()] = p
		}
	}
	return r
}

// Get returns the Provider for name.
func (r *Registry) Get(name string) (Provider, bool) {
	if r == nil {
		return nil, false
	}
	p, ok := r.providers[strings.ToLower(strings.TrimSpace(name))]
	return p, ok
}

// Names returns registered provider names sorted alphabetically.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	names := make([]string, 0, len(r.providers))
	for name := range r.providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// All returns registered providers in deterministic name order.
func (r *Registry) All() []Provider {
	names := r.Names()
	out := make([]Provider, 0, len(names))
	for _, n := range names {
		out = append(out, r.providers[n])
	}
	return out
}

// NormalizeUsedToRemaining converts a % used value to clamped remaining % [0, 100].
func NormalizeUsedToRemaining(usedPct float64) float64 {
	if math.IsNaN(usedPct) || math.IsInf(usedPct, 0) {
		return 0
	}
	rem := 100.0 - usedPct
	if rem < 0 {
		return 0
	}
	if rem > 100 {
		return 100
	}
	return math.Round(rem*100) / 100
}

// NormalizeFractionToRemaining converts a remaining fraction [0, 1] to clamped % [0, 100].
func NormalizeFractionToRemaining(frac float64) float64 {
	if math.IsNaN(frac) || math.IsInf(frac, 0) {
		return 0
	}
	pct := frac * 100.0
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return math.Round(pct*100) / 100
}

// ComputeBinding computes the minimum remaining percentage and its owning group across buckets.
func ComputeBinding(buckets []Bucket) (*float64, string) {
	if len(buckets) == 0 {
		return nil, ""
	}
	minIdx := 0
	for i := 1; i < len(buckets); i++ {
		if buckets[i].RemainingPct < buckets[minIdx].RemainingPct {
			minIdx = i
		}
	}
	v := buckets[minIdx].RemainingPct
	return &v, buckets[minIdx].Group
}

// RedactString replaces any occurrences of sensitive values with "[REDACTED]".
func RedactString(s string, secrets ...string) string {
	out := s
	for _, sec := range secrets {
		sec = strings.TrimSpace(sec)
		if len(sec) >= 6 {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	return out
}

// RedactError returns a new error with sensitive values scrubbed from its message.
func RedactError(err error, secrets ...string) error {
	if err == nil {
		return nil
	}
	msg := RedactString(err.Error(), secrets...)
	if msg == err.Error() {
		return err
	}
	return errors.New(msg)
}

// CacheKey returns the canonical usage-cache key for (provider, accountID).
func CacheKey(providerName, accountID string) string {
	return fmt.Sprintf("%s:%s", providerName, accountID)
}
