package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/atbe/subhop/internal/config"
)

const (
	CurrentRegistrySchema = 1
	MinPriority           = 0
	MaxPriority           = 1000
	maxVaultFileBytes     = 4 << 20
)

var (
	validIDRe       = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	validProviderRe = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
	validSuffixRe   = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,32}$`)
)

// AccountRecord holds non-secret index metadata for a managed account.
type AccountRecord struct {
	ID            string     `json:"id"`
	Provider      string     `json:"provider"`
	Email         string     `json:"email"`
	Alias         string     `json:"alias,omitempty"`
	Subject       string     `json:"subject,omitempty"`
	OrgID         string     `json:"org_id,omitempty"`
	OrgName       string     `json:"org_name,omitempty"`
	AuthMethod    string     `json:"auth_method,omitempty"`
	ProjectID     string     `json:"project_id,omitempty"`
	Region        string     `json:"region,omitempty"`
	Plan          string     `json:"plan,omitempty"`
	Fingerprint   string     `json:"fingerprint"`
	Generation    int64      `json:"generation,omitempty"`
	Priority      int        `json:"priority,omitempty"`
	Disabled      bool       `json:"disabled,omitempty"`
	Quarantined   bool       `json:"quarantined,omitempty"`
	QuarantineMsg string     `json:"quarantine_msg,omitempty"`
	QuarantineAt  *time.Time `json:"quarantine_at,omitempty"`
	AddedAt       time.Time  `json:"added_at"`
	LastUsedAt    time.Time  `json:"last_used_at"`
}

// ProviderState tracks active (hint-only), previous account IDs, and monotonic
// activation generation per provider.
type ProviderState struct {
	ActiveID      string `json:"active_id,omitempty"`
	PreviousID    string `json:"previous_id,omitempty"`
	ActivationGen uint64 `json:"activation_gen,omitempty"`
}

// Registry is the non-authoritative account index stored in registry.json.
type Registry struct {
	SchemaVersion int                      `json:"schema_version"`
	Providers     map[string]ProviderState `json:"providers"`
	Accounts      []AccountRecord          `json:"accounts"`
}

// NewRegistry returns an initialized empty Registry.
func NewRegistry() *Registry {
	return &Registry{
		SchemaVersion: CurrentRegistrySchema,
		Providers:     make(map[string]ProviderState),
		Accounts:      []AccountRecord{},
	}
}

// FindAccount looks up an account by provider and exact ID.
func (r *Registry) FindAccount(provider, id string) (AccountRecord, bool) {
	for _, a := range r.Accounts {
		if a.Provider == provider && a.ID == id {
			return a, true
		}
	}
	return AccountRecord{}, false
}

// AccountsForProvider returns a copy of accounts belonging to provider.
func (r *Registry) AccountsForProvider(provider string) []AccountRecord {
	var out []AccountRecord
	for _, a := range r.Accounts {
		if provider == "" || a.Provider == provider {
			out = append(out, a)
		}
	}
	return out
}

// UpsertAccount inserts or updates an account record by (provider, id).
func (r *Registry) UpsertAccount(rec AccountRecord) {
	if r.Providers == nil {
		r.Providers = make(map[string]ProviderState)
	}
	for i := range r.Accounts {
		if r.Accounts[i].Provider == rec.Provider && r.Accounts[i].ID == rec.ID {
			r.Accounts[i] = rec
			return
		}
	}
	r.Accounts = append(r.Accounts, rec)
}

// RemoveAccount removes an account by (provider, id) and clears stale active/previous refs.
func (r *Registry) RemoveAccount(provider, id string) bool {
	removed := false
	next := r.Accounts[:0]
	for _, a := range r.Accounts {
		if a.Provider == provider && a.ID == id {
			removed = true
			continue
		}
		next = append(next, a)
	}
	r.Accounts = next
	if state, ok := r.Providers[provider]; ok {
		if state.ActiveID == id {
			state.ActiveID = ""
		}
		if state.PreviousID == id {
			state.PreviousID = ""
		}
		r.Providers[provider] = state
	}
	return removed
}

// SetActive updates active/previous hints for a provider without bumping ActivationGen.
func (r *Registry) SetActive(provider, newActiveID string) {
	if r.Providers == nil {
		r.Providers = make(map[string]ProviderState)
	}
	state := r.Providers[provider]
	if state.ActiveID != "" && state.ActiveID != newActiveID {
		state.PreviousID = state.ActiveID
	}
	state.ActiveID = newActiveID
	if state.PreviousID == state.ActiveID {
		state.PreviousID = ""
	}
	r.Providers[provider] = state
}

// ActiveGen returns the monotonic activation generation for provider.
func (r *Registry) ActiveGen(provider string) uint64 {
	if r == nil || r.Providers == nil {
		return 0
	}
	return r.Providers[provider].ActivationGen
}

// BumpActivationGen increments and returns provider's monotonic activation generation.
func (r *Registry) BumpActivationGen(provider string) uint64 {
	if r.Providers == nil {
		r.Providers = make(map[string]ProviderState)
	}
	state := r.Providers[provider]
	state.ActivationGen++
	r.Providers[provider] = state
	return state.ActivationGen
}

// Activate updates active/previous hints and atomically increments ActivationGen
// for a real activation or same-account credential replacement.
func (r *Registry) Activate(provider, newActiveID string) uint64 {
	r.SetActive(provider, newActiveID)
	return r.BumpActivationGen(provider)
}

// Vault provides directory-anchored, encrypted, atomic storage for snapshots,
// sidecars, backups, journals, and registry metadata.
type Vault struct {
	paths               config.Paths
	settings            config.Settings
	root                *os.Root
	key                 []byte
	allowPlaintext      bool
	hookMu              sync.RWMutex
	beforeSaveRegistry  func() error
	beforeCommitJournal func(provider string) error
}

// OpenVault initializes the vault directories, anchors an os.Root handle on
// DataDir, and loads or initializes encryption.key when encryption is enabled.
func OpenVault(paths config.Paths, settings config.Settings) (*Vault, error) {
	settings = settings.Normalize()
	for _, dir := range []string{paths.DataDir, paths.AccountsDir, paths.BackupsDir, paths.SessionsDir} {
		if err := config.EnsurePrivateDir(dir); err != nil {
			return nil, fmt.Errorf("ensure vault dir %s: %w", dir, err)
		}
	}
	root, err := os.OpenRoot(paths.DataDir)
	if err != nil {
		return nil, fmt.Errorf("open vault root %s: %w", paths.DataDir, err)
	}
	hasEnc := vaultHasEncryptedFiles(paths.AccountsDir) || vaultHasEncryptedFiles(paths.BackupsDir)
	var key []byte
	if settings.EncryptSnapshots || hasEnc {
		key, err = loadOrCreateVaultKey(paths.EncryptionKey, hasEnc)
		if err != nil {
			_ = root.Close()
			return nil, err
		}
	}
	return &Vault{
		paths:          paths,
		settings:       settings,
		root:           root,
		key:            key,
		allowPlaintext: !settings.EncryptSnapshots,
	}, nil
}

// OpenVaultReadOnly opens an existing vault strictly read-only without creating
// directories, changing permissions, or generating encryption.key.
func OpenVaultReadOnly(paths config.Paths, settings config.Settings) (*Vault, error) {
	settings = settings.Normalize()
	var root *os.Root
	if info, err := os.Lstat(paths.DataDir); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		r, rerr := os.OpenRoot(paths.DataDir)
		if rerr != nil {
			return nil, fmt.Errorf("open vault root %s: %w", paths.DataDir, rerr)
		}
		root = r
	}
	hasEnc := vaultHasEncryptedFiles(paths.AccountsDir) || vaultHasEncryptedFiles(paths.BackupsDir)
	var key []byte
	if raw, err := ReadFileNoFollow(paths.EncryptionKey, 256); err == nil {
		k, perr := parseVaultKey(raw)
		if perr != nil {
			if root != nil {
				_ = root.Close()
			}
			return nil, perr
		}
		key = k
	} else if !errors.Is(err, os.ErrNotExist) {
		if root != nil {
			_ = root.Close()
		}
		return nil, fmt.Errorf("read encryption key: %w", err)
	} else if hasEnc {
		if root != nil {
			_ = root.Close()
		}
		return nil, ErrMissingEncryptionKey
	}
	return &Vault{
		paths:          paths,
		settings:       settings,
		root:           root,
		key:            key,
		allowPlaintext: !settings.EncryptSnapshots,
	}, nil
}

// VaultHasPlaintextFiles reports whether any unencrypted snapshot or backup JSON files exist.
func VaultHasPlaintextFiles(paths config.Paths) bool {
	for _, dir := range []string{paths.AccountsDir, paths.BackupsDir} {
		if dir == "" {
			continue
		}
		found := false
		_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d == nil || d.IsDir() {
				return nil
			}
			name := d.Name()
			if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".enc") {
				return nil
			}
			if strings.HasSuffix(name, ".json") {
				found = true
				return io.EOF
			}
			return nil
		})
		if found {
			return true
		}
	}
	return false
}

// Close releases the anchored os.Root file descriptor.
func (v *Vault) Close() error {
	if v == nil || v.root == nil {
		return nil
	}
	return v.root.Close()
}

// Paths returns the vault's resolved Paths.
func (v *Vault) Paths() config.Paths { return v.paths }

// Settings returns the vault's normalized Settings.
func (v *Vault) Settings() config.Settings { return v.settings }

// SetAllowPlaintext enables explicit migration mode for reading legacy plaintext snapshots.
func (v *Vault) SetAllowPlaintext(allow bool) { v.allowPlaintext = allow }

// SetBeforeSaveRegistryHook installs an optional hook invoked before registry.json is written.
func (v *Vault) SetBeforeSaveRegistryHook(fn func() error) {
	v.hookMu.Lock()
	v.beforeSaveRegistry = fn
	v.hookMu.Unlock()
}

// SetBeforeCommitJournalHook installs an optional hook invoked before a pending journal is deleted.
func (v *Vault) SetBeforeCommitJournalHook(fn func(provider string) error) {
	v.hookMu.Lock()
	v.beforeCommitJournal = fn
	v.hookMu.Unlock()
}

func (v *Vault) runBeforeSaveRegistryHook() error {
	v.hookMu.RLock()
	fn := v.beforeSaveRegistry
	v.hookMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn()
}

func (v *Vault) runBeforeCommitJournalHook(provider string) error {
	v.hookMu.RLock()
	fn := v.beforeCommitJournal
	v.hookMu.RUnlock()
	if fn == nil {
		return nil
	}
	return fn(provider)
}

// ValidateID checks that an account ID is safe for path construction.
func (v *Vault) ValidateID(id string) error {
	if !validIDRe.MatchString(id) {
		return fmt.Errorf("invalid account id %q", id)
	}
	return nil
}

// ValidateProvider checks that a provider name is safe for path construction.
func (v *Vault) ValidateProvider(provider string) error {
	if !validProviderRe.MatchString(provider) {
		return fmt.Errorf("invalid provider name %q", provider)
	}
	return nil
}

func vaultHasEncryptedFiles(dir string) bool {
	found := false
	_ = filepath.WalkDir(dir, func(_ string, d os.DirEntry, walkErr error) error {
		if walkErr == nil && d != nil && !d.IsDir() && strings.HasSuffix(d.Name(), ".enc") {
			found = true
			return io.EOF
		}
		return nil
	})
	return found
}

// readRootFile reads a regular file strictly inside the anchored os.Root.
func (v *Vault) readRootFile(relPath string) ([]byte, error) {
	if v == nil || v.root == nil {
		return nil, os.ErrNotExist
	}
	f, err := v.root.Open(relPath)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("vault entry %s is not a regular file", relPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxVaultFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxVaultFileBytes {
		return nil, fmt.Errorf("vault entry %s exceeds max size", relPath)
	}
	return data, nil
}

func (v *Vault) writeRootAtomic(relPath string, data []byte) error {
	clean := filepath.Clean(relPath)
	if filepath.IsAbs(clean) || strings.HasPrefix(clean, "..") {
		return fmt.Errorf("unsafe relative vault path: %q", relPath)
	}
	full := filepath.Join(v.paths.DataDir, clean)
	return WriteFileAtomic(full, data, 0o600)
}

func (v *Vault) snapshotRelPath(provider, id string, encrypted bool) (string, error) {
	if err := v.ValidateProvider(provider); err != nil {
		return "", err
	}
	if err := v.ValidateID(id); err != nil {
		return "", err
	}
	ext := ".json"
	if encrypted {
		ext = ".enc"
	}
	return filepath.Join("accounts", provider, id+ext), nil
}

// WriteSnapshot encrypts (if enabled) and atomically persists an account snapshot.
func (v *Vault) WriteSnapshot(provider, id string, plaintext []byte) error {
	if err := v.ValidateProvider(provider); err != nil {
		return err
	}
	if err := v.ValidateID(id); err != nil {
		return err
	}
	if err := config.EnsurePrivateDir(filepath.Join(v.paths.AccountsDir, provider)); err != nil {
		return err
	}
	payload := plaintext
	encrypted := v.settings.EncryptSnapshots
	if encrypted {
		var err error
		payload, err = encryptPayload(v.key, plaintext)
		if err != nil {
			return err
		}
	}
	rel, err := v.snapshotRelPath(provider, id, encrypted)
	if err != nil {
		return err
	}
	if err := v.writeRootAtomic(rel, payload); err != nil {
		return err
	}
	// Remove opposite extension if migrating between plaintext and encrypted.
	altRel, _ := v.snapshotRelPath(provider, id, !encrypted)
	_ = v.root.Remove(altRel)
	return nil
}

// ReadSnapshot reads and decrypts an account snapshot from the vault.
func (v *Vault) ReadSnapshot(provider, id string) ([]byte, error) {
	encRel, err := v.snapshotRelPath(provider, id, true)
	if err != nil {
		return nil, err
	}
	if raw, err := v.readRootFile(encRel); err == nil {
		return decryptPayload(v.key, raw, false)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	plainRel, err := v.snapshotRelPath(provider, id, false)
	if err != nil {
		return nil, err
	}
	raw, err := v.readRootFile(plainRel)
	if err != nil {
		return nil, err
	}
	return decryptPayload(v.key, raw, v.allowPlaintext)
}

// DeleteSnapshot removes a snapshot file (both .enc and .json if present).
func (v *Vault) DeleteSnapshot(provider, id string) error {
	if err := v.ValidateProvider(provider); err != nil {
		return err
	}
	if err := v.ValidateID(id); err != nil {
		return err
	}
	var firstErr error
	for _, enc := range []bool{true, false} {
		rel, _ := v.snapshotRelPath(provider, id, enc)
		if err := v.root.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// ListSnapshotIDs returns sorted account IDs present in accounts/<provider>.
func (v *Vault) ListSnapshotIDs(provider string) ([]string, error) {
	if err := v.ValidateProvider(provider); err != nil {
		return nil, err
	}
	dir := filepath.Join(v.paths.AccountsDir, provider)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	seen := make(map[string]struct{})
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		name := e.Name()
		var id string
		switch {
		case strings.HasSuffix(name, ".enc"):
			id = strings.TrimSuffix(name, ".enc")
		case strings.HasSuffix(name, ".json"):
			id = strings.TrimSuffix(name, ".json")
		default:
			continue
		}
		if validIDRe.MatchString(id) {
			seen[id] = struct{}{}
		}
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids, nil
}

func (v *Vault) sidecarRelPath(provider, id, suffix string) (string, error) {
	if err := v.ValidateProvider(provider); err != nil {
		return "", err
	}
	if err := v.ValidateID(id); err != nil {
		return "", err
	}
	if !validSuffixRe.MatchString(suffix) || strings.Contains(suffix, "..") {
		return "", fmt.Errorf("invalid sidecar suffix %q", suffix)
	}
	return filepath.Join("accounts", provider, id+"."+suffix), nil
}

// WriteSidecar atomically writes a plaintext sidecar file (e.g. installation_id).
func (v *Vault) WriteSidecar(provider, id, suffix string, data []byte) error {
	rel, err := v.sidecarRelPath(provider, id, suffix)
	if err != nil {
		return err
	}
	if err := config.EnsurePrivateDir(filepath.Join(v.paths.AccountsDir, provider)); err != nil {
		return err
	}
	return v.writeRootAtomic(rel, data)
}

// ReadSidecar reads a sidecar file strictly inside the vault root.
func (v *Vault) ReadSidecar(provider, id, suffix string) ([]byte, error) {
	rel, err := v.sidecarRelPath(provider, id, suffix)
	if err != nil {
		return nil, err
	}
	return v.readRootFile(rel)
}

// DeleteSidecar removes a sidecar file if present.
func (v *Vault) DeleteSidecar(provider, id, suffix string) error {
	rel, err := v.sidecarRelPath(provider, id, suffix)
	if err != nil {
		return err
	}
	err = v.root.Remove(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// LoadRegistry reads registry.json, returning an empty Registry if absent.
func (v *Vault) LoadRegistry() (*Registry, error) {
	data, err := v.readRootFile("registry.json")
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NewRegistry(), nil
		}
		return nil, fmt.Errorf("read registry: %w", err)
	}
	reg := NewRegistry()
	if err := json.Unmarshal(data, reg); err != nil {
		return nil, fmt.Errorf("parse registry: %w", err)
	}
	if reg.SchemaVersion > CurrentRegistrySchema {
		return nil, fmt.Errorf("unsupported registry schema version %d", reg.SchemaVersion)
	}
	if reg.SchemaVersion == 0 {
		reg.SchemaVersion = CurrentRegistrySchema
	}
	if reg.Providers == nil {
		reg.Providers = make(map[string]ProviderState)
	}
	if reg.Accounts == nil {
		reg.Accounts = []AccountRecord{}
	}
	return reg, nil
}

// SaveRegistry backs up the prior registry.json (when changed) and atomically writes reg.
func (v *Vault) SaveRegistry(reg *Registry) error {
	if reg == nil {
		return errors.New("cannot save nil registry")
	}
	if err := v.runBeforeSaveRegistryHook(); err != nil {
		return err
	}
	if reg.SchemaVersion == 0 {
		reg.SchemaVersion = CurrentRegistrySchema
	}
	if reg.Providers == nil {
		reg.Providers = make(map[string]ProviderState)
	}
	encoded, err := json.MarshalIndent(reg, "", "  ")
	if err != nil {
		return fmt.Errorf("encode registry: %w", err)
	}
	encoded = append(encoded, '\n')

	if prev, err := v.readRootFile("registry.json"); err == nil && len(prev) > 0 {
		if SHA256Hex(prev) != SHA256Hex(encoded) {
			ts := time.Now().UTC().Format("20060102T150405.000000000Z")
			bakRel := filepath.Join("backups", "registry-"+ts+".json")
			_ = v.writeRootAtomic(bakRel, prev)
			v.pruneBackups("registry-", ".json")
		}
	}
	if err := v.writeRootAtomic("registry.json", encoded); err != nil {
		return fmt.Errorf("save registry: %w", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(v.paths.RegistryFile, 0o600)
	}
	return nil
}

// RebuildRegistry reconstructs registry.json from authoritative account snapshots,
// preserving salvageable aliases, priorities, disabled flags, and active/previous hints.
func (v *Vault) RebuildRegistry(providers []string, rebuilder func(provider, id string, plaintext []byte) (AccountRecord, error)) (*Registry, []string, error) {
	prev, _ := v.LoadRegistry()
	rebuilt := NewRegistry()
	var warnings []string

	for _, prov := range providers {
		if err := v.ValidateProvider(prov); err != nil {
			continue
		}
		ids, err := v.ListSnapshotIDs(prov)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: list snapshots: %v", prov, err))
			continue
		}
		for _, id := range ids {
			raw, err := v.ReadSnapshot(prov, id)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("%s/%s: unreadable snapshot: %v", prov, id, err))
				continue
			}
			rec, err := rebuilder(prov, id, raw)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("%s/%s: invalid snapshot: %v", prov, id, err))
				continue
			}
			if prev != nil {
				if old, ok := prev.FindAccount(prov, rec.ID); ok {
					if rec.Alias == "" {
						rec.Alias = old.Alias
					}
					rec.Priority = old.Priority
					rec.Disabled = old.Disabled
					if !old.AddedAt.IsZero() {
						rec.AddedAt = old.AddedAt
					}
					if !old.LastUsedAt.IsZero() {
						rec.LastUsedAt = old.LastUsedAt
					}
				}
			}
			rebuilt.UpsertAccount(rec)
		}
		if prev != nil {
			if st, ok := prev.Providers[prov]; ok {
				var clean ProviderState
				if _, ok := rebuilt.FindAccount(prov, st.ActiveID); ok {
					clean.ActiveID = st.ActiveID
				}
				if _, ok := rebuilt.FindAccount(prov, st.PreviousID); ok && st.PreviousID != clean.ActiveID {
					clean.PreviousID = st.PreviousID
				}
				clean.ActivationGen = st.ActivationGen
				rebuilt.Providers[prov] = clean
			}
		}
	}

	if err := v.SaveRegistry(rebuilt); err != nil {
		return nil, warnings, err
	}
	return rebuilt, warnings, nil
}
