package agy

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/atbe/cliswap/internal/store"
)

const installIDSidecar = "installation_id"

// NewUUIDv4 generates a random RFC 4122 version-4 UUID string (36 bytes).
func NewUUIDv4() string {
	var b [16]byte
	_, _ = io.ReadFull(rand.Reader, b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ReadInstallID reads the live installation_id file if present.
func ReadInstallID(path string) (string, error) {
	raw, err := store.ReadFileNoFollow(path, 256)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

// WriteInstallID atomically writes a UUID to installation_id with 0600 perms.
func WriteInstallID(path, id string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return errors.New("empty installation_id")
	}
	return store.WriteFileAtomic(path, []byte(id), 0o600)
}

// EnsureAccountInstallID returns the stored installation_id for accountID, or
// claims the live installation_id if unbound (first account), or mints a fresh UUIDv4.
func EnsureAccountInstallID(v *store.Vault, accountID, livePath string, claimedByOthers map[string]bool) (string, error) {
	if raw, err := v.ReadSidecar("agy", accountID, installIDSidecar); err == nil {
		if id := strings.TrimSpace(string(raw)); id != "" {
			return id, nil
		}
	}
	liveID, _ := ReadInstallID(livePath)
	chosen := ""
	if liveID != "" && !claimedByOthers[liveID] {
		chosen = liveID
	} else {
		chosen = NewUUIDv4()
	}
	if err := v.WriteSidecar("agy", accountID, installIDSidecar, []byte(chosen)); err != nil {
		return "", fmt.Errorf("persist installation_id sidecar: %w", err)
	}
	return chosen, nil
}

// ClaimedInstallIDs collects installation IDs already bound to other accounts.
func ClaimedInstallIDs(v *store.Vault, accounts []store.AccountRecord, excludeID string) map[string]bool {
	claimed := make(map[string]bool)
	for _, acct := range accounts {
		if acct.Provider != "agy" || acct.ID == excludeID {
			continue
		}
		if raw, err := v.ReadSidecar("agy", acct.ID, installIDSidecar); err == nil {
			if id := strings.TrimSpace(string(raw)); id != "" {
				claimed[id] = true
			}
		}
	}
	return claimed
}

// SyncSettingsJSON merges the gcp block into ~/.gemini/antigravity-cli/settings.json
// for GCP PayGo accounts and removes it for consumer accounts, preserving all
// unrelated user settings (such as trustedWorkspaces).
func SyncSettingsJSON(settingsPath, authMethod, projectID, region string) error {
	isGCP := strings.EqualFold(strings.TrimSpace(authMethod), AuthMethodGCP)

	var doc map[string]any
	raw, err := store.ReadFileNoFollow(settingsPath, 1<<20)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read agy settings.json: %w", err)
		}
		if !isGCP {
			// Consumer account and settings.json does not exist: nothing to remove.
			return nil
		}
		doc = make(map[string]any)
	} else {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("parse agy settings.json: %w", err)
		}
		if doc == nil {
			doc = make(map[string]any)
		}
	}

	if isGCP {
		proj := strings.TrimSpace(projectID)
		if proj == "" {
			return errors.New("gcp account missing project_id for settings.json sync")
		}
		loc := strings.TrimSpace(region)
		if loc == "" {
			loc = "global"
		}
		doc["gcp"] = map[string]any{
			"project":  proj,
			"location": loc,
		}
	} else {
		if _, had := doc["gcp"]; !had {
			return nil
		}
		delete(doc, "gcp")
	}

	encoded, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return fmt.Errorf("encode agy settings.json: %w", err)
	}
	encoded = append(encoded, '\n')
	return store.WriteFileAtomic(settingsPath, encoded, 0o600)
}

// CheckSettingsGCPConsistency returns (ok, detail) verifying settings.json aligns
// with the live account's auth_method and project_id.
func CheckSettingsGCPConsistency(settingsPath string, tf TokenFile) (bool, string) {
	raw, err := store.ReadFileNoFollow(settingsPath, 1<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			if tf.CanonicalAuthMethod() == AuthMethodGCP {
				return false, "GCP account active but settings.json is missing"
			}
			return true, "consumer account (no settings.json)"
		}
		return false, fmt.Sprintf("unreadable settings.json: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, fmt.Sprintf("corrupt settings.json: %v", err)
	}
	gcpRaw, hasGCP := doc["gcp"]
	if tf.CanonicalAuthMethod() == AuthMethodGCP {
		gcpMap, ok := gcpRaw.(map[string]any)
		if !hasGCP || !ok {
			return false, "GCP account active but gcp block missing in settings.json"
		}
		proj, _ := gcpMap["project"].(string)
		if strings.TrimSpace(proj) != strings.TrimSpace(tf.ProjectID) {
			return false, fmt.Sprintf("settings.json gcp.project=%q does not match token project_id=%q", proj, tf.ProjectID)
		}
		return true, fmt.Sprintf("GCP settings synced (project=%s)", proj)
	}
	if hasGCP {
		return false, "consumer account active but stale gcp block present in settings.json"
	}
	return true, "consumer settings synced (no gcp block)"
}
