package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/atbe/subhop/internal/config"
)

var backupSeq atomic.Uint64

// SurfaceJournal records pre-write state for one live credential/config surface.
type SurfaceJournal struct {
	Surface                  string `json:"surface"`
	Path                     string `json:"path,omitempty"`
	Existed                  bool   `json:"existed"`
	BackupPath               string `json:"backup_path,omitempty"`
	BeforeFingerprint        string `json:"before_fingerprint,omitempty"`
	ExpectedAfterFingerprint string `json:"expected_after_fingerprint,omitempty"`
}

// JournalEntry is a durable pre-switch rollback journal (.journal.json).
type JournalEntry struct {
	Provider   string           `json:"provider"`
	StartedAt  time.Time        `json:"started_at"`
	TargetID   string           `json:"target_id"`
	OutgoingID string           `json:"outgoing_id,omitempty"`
	BackupGen  int64            `json:"backup_gen,omitempty"`
	JournalGen int64            `json:"journal_gen,omitempty"`
	Phase      string           `json:"phase"` // "prepared" | "mutating" | "committed"
	Surfaces   []SurfaceJournal `json:"surfaces"`
}

// RefreshIntent is persisted before POSTing a single-use refresh token.
type RefreshIntent struct {
	Provider          string    `json:"provider"`
	AccountID         string    `json:"account_id"`
	StartedAt         time.Time `json:"started_at"`
	BeforeFingerprint string    `json:"before_fingerprint"`
}

// ReconcileGeneration returns the newer of backupGen and journalGen so crash
// recovery never reinstalls a spent refresh-token generation.
func ReconcileGeneration(backupGen, journalGen int64) int64 {
	if backupGen > journalGen {
		return backupGen
	}
	return journalGen
}

func (v *Vault) journalRelPath(provider string) (string, error) {
	provider = strings.TrimSpace(provider)
	if provider == "" {
		return ".journal.json", nil
	}
	if err := v.ValidateProvider(provider); err != nil {
		return "", err
	}
	return ".journal-" + provider + ".json", nil
}

// BeginJournal atomically persists a provider-scoped pending switch journal
// (.journal-<provider>.json) before any live write.
func (v *Vault) BeginJournal(entry JournalEntry) error {
	if entry.StartedAt.IsZero() {
		entry.StartedAt = time.Now().UTC()
	}
	if entry.Phase == "" {
		entry.Phase = "prepared"
	}
	return v.UpdateJournal(entry)
}

// UpdateJournal atomically writes .journal-<provider>.json.
func (v *Vault) UpdateJournal(entry JournalEntry) error {
	rel, err := v.journalRelPath(entry.Provider)
	if err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(entry, "", "  ")
	if err != nil {
		return fmt.Errorf("encode journal: %w", err)
	}
	encoded = append(encoded, '\n')
	return v.writeRootAtomic(rel, encoded)
}

// CommitJournalFor deletes the provider-scoped journal (and legacy .journal.json if it matches provider),
// then cleans up any journal-scoped ("journal-*") backups referenced by the committed entry.
func (v *Vault) CommitJournalFor(provider string) error {
	rel, err := v.journalRelPath(provider)
	if err != nil {
		return err
	}
	if err := v.runBeforeCommitJournalHook(provider); err != nil {
		return err
	}
	var committed []*JournalEntry
	if existing, rerr := v.readJournalFile(rel); rerr == nil && existing != nil {
		committed = append(committed, existing)
	}
	if err := v.root.Remove(rel); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if rel != ".journal.json" {
		if legacy, lerr := v.readJournalFile(".journal.json"); lerr == nil && legacy != nil && legacy.Provider == provider {
			committed = append(committed, legacy)
			_ = v.root.Remove(".journal.json")
		}
	}
	for _, entry := range committed {
		for _, s := range entry.Surfaces {
			if strings.HasPrefix(filepath.Base(s.BackupPath), "journal-") {
				_ = v.RemoveBackup(s.BackupPath)
			}
		}
	}
	return nil
}

// CommitJournal removes legacy .journal.json, and if only one provider-scoped
// journal exists, removes it for backward compatibility.
func (v *Vault) CommitJournal() error {
	if err := v.root.Remove(".journal.json"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	pending, err := v.PendingJournals()
	if err != nil {
		return err
	}
	if len(pending) == 1 {
		return v.CommitJournalFor(pending[0].Provider)
	}
	return nil
}

func (v *Vault) readJournalFile(rel string) (*JournalEntry, error) {
	data, err := v.readRootFile(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read journal %s: %w", rel, err)
	}
	var entry JournalEntry
	if err := json.Unmarshal(data, &entry); err != nil {
		return nil, fmt.Errorf("parse journal %s: %w", rel, err)
	}
	return &entry, nil
}

// PendingJournalFor returns the pending JournalEntry for provider, checking
// .journal-<provider>.json first and falling back to legacy .journal.json.
func (v *Vault) PendingJournalFor(provider string) (*JournalEntry, error) {
	rel, err := v.journalRelPath(provider)
	if err != nil {
		return nil, err
	}
	if entry, err := v.readJournalFile(rel); err != nil {
		return nil, err
	} else if entry != nil {
		return entry, nil
	}
	if rel != ".journal.json" {
		if legacy, err := v.readJournalFile(".journal.json"); err != nil {
			return nil, err
		} else if legacy != nil && legacy.Provider == provider {
			return legacy, nil
		}
	}
	return nil, nil
}

// PendingJournals returns all pending crash journals across providers (namespaced + legacy).
func (v *Vault) PendingJournals() ([]JournalEntry, error) {
	entries, err := os.ReadDir(v.paths.DataDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if name == ".journal.json" || (strings.HasPrefix(name, ".journal-") && strings.HasSuffix(name, ".json")) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var out []JournalEntry
	for _, name := range names {
		je, err := v.readJournalFile(name)
		if err != nil {
			return nil, err
		}
		if je != nil {
			out = append(out, *je)
		}
	}
	return out, nil
}

// PendingJournal returns the first pending JournalEntry across all providers, or nil.
func (v *Vault) PendingJournal() (*JournalEntry, error) {
	all, err := v.PendingJournals()
	if err != nil || len(all) == 0 {
		return nil, err
	}
	je := all[0]
	return &je, nil
}

func (v *Vault) refreshIntentRelPath(provider, id string) (string, error) {
	if err := v.ValidateProvider(provider); err != nil {
		return "", err
	}
	if err := v.ValidateID(id); err != nil {
		return "", err
	}
	return filepath.Join("accounts", provider, ".refresh-intent-"+id+".json"), nil
}

// WriteRefreshIntent durably writes a pre-POST refresh intent marker.
func (v *Vault) WriteRefreshIntent(intent RefreshIntent) error {
	rel, err := v.refreshIntentRelPath(intent.Provider, intent.AccountID)
	if err != nil {
		return err
	}
	if err := config.EnsurePrivateDir(filepath.Join(v.paths.AccountsDir, intent.Provider)); err != nil {
		return err
	}
	if intent.StartedAt.IsZero() {
		intent.StartedAt = time.Now().UTC()
	}
	encoded, err := json.MarshalIndent(intent, "", "  ")
	if err != nil {
		return fmt.Errorf("encode refresh intent: %w", err)
	}
	encoded = append(encoded, '\n')
	return v.writeRootAtomic(rel, encoded)
}

// ReadRefreshIntent reads an unresolved refresh intent marker, returning nil if absent.
func (v *Vault) ReadRefreshIntent(provider, id string) (*RefreshIntent, error) {
	rel, err := v.refreshIntentRelPath(provider, id)
	if err != nil {
		return nil, err
	}
	data, err := v.readRootFile(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read refresh intent: %w", err)
	}
	var intent RefreshIntent
	if err := json.Unmarshal(data, &intent); err != nil {
		return nil, fmt.Errorf("parse refresh intent: %w", err)
	}
	return &intent, nil
}

// ClearRefreshIntent deletes the refresh intent marker after successor persistence.
func (v *Vault) ClearRefreshIntent(provider, id string) error {
	rel, err := v.refreshIntentRelPath(provider, id)
	if err != nil {
		return err
	}
	err = v.root.Remove(rel)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// SaveBackup encrypts (if enabled) and stores a pre-switch, foreign, or journal surface backup.
// kind must be "active", "foreign", or "journal". Returns the vault-relative path.
func (v *Vault) SaveBackup(kind, provider string, plaintext []byte) (string, error) {
	if kind != "active" && kind != "foreign" && kind != "journal" {
		return "", fmt.Errorf("invalid backup kind %q", kind)
	}
	if err := v.ValidateProvider(provider); err != nil {
		return "", err
	}
	payload := plaintext
	ext := ".json"
	if v.settings.EncryptSnapshots {
		var err error
		payload, err = encryptPayload(v.key, plaintext)
		if err != nil {
			return "", err
		}
		ext = ".enc"
	}
	ts := time.Now().UTC().Format("20060102T150405.000000000Z")
	seq := backupSeq.Add(1)
	prefix := kind + "-" + provider + "-"
	rel := filepath.Join("backups", fmt.Sprintf("%s%s-%04d%s", prefix, ts, seq, ext))
	if err := v.writeRootAtomic(rel, payload); err != nil {
		return "", err
	}
	if kind == "active" {
		v.pruneBackups(prefix, ext)
	}
	return rel, nil
}

// RemoveBackup deletes a single backup file inside backups/ by vault-relative path.
func (v *Vault) RemoveBackup(relPath string) error {
	clean := filepath.Clean(relPath)
	if !strings.HasPrefix(clean, "backups"+string(os.PathSeparator)) {
		return fmt.Errorf("invalid backup path %q", relPath)
	}
	err := v.root.Remove(clean)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ReadBackup reads and decrypts a backup by its vault-relative path.
func (v *Vault) ReadBackup(relPath string) ([]byte, error) {
	clean := filepath.Clean(relPath)
	if !strings.HasPrefix(clean, "backups"+string(os.PathSeparator)) {
		return nil, fmt.Errorf("invalid backup path %q", relPath)
	}
	raw, err := v.readRootFile(clean)
	if err != nil {
		return nil, err
	}
	return decryptPayload(v.key, raw, v.allowPlaintext)
}

// ListBackups returns vault-relative backup paths sorted newest-first.
func (v *Vault) ListBackups(provider string) ([]string, error) {
	entries, err := os.ReadDir(v.paths.BackupsDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if provider != "" && !strings.Contains(name, "-"+provider+"-") {
			continue
		}
		if strings.HasPrefix(name, "active-") || strings.HasPrefix(name, "foreign-") {
			out = append(out, filepath.Join("backups", name))
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(out)))
	return out, nil
}

func (v *Vault) pruneBackups(prefix, suffix string) {
	keep := v.settings.BackupRetention
	if keep <= 0 {
		keep = 5
	}
	entries, err := os.ReadDir(v.paths.BackupsDir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix) {
			names = append(names, name)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for i := keep; i < len(names); i++ {
		_ = v.root.Remove(filepath.Join("backups", names[i]))
	}
}
