package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/store"
)

// accountMoveIdentity uniquely identifies a Claude Code login identity
// (accountUuid + organizationUuid) for ~/.claude.json approvedAccountMoves.
type accountMoveIdentity struct {
	AccountUUID      string
	OrganizationUUID string
}

func newAccountMoveIdentity(accountUUID, orgUUID string) (accountMoveIdentity, bool) {
	id := accountMoveIdentity{
		AccountUUID:      strings.TrimSpace(accountUUID),
		OrganizationUUID: strings.TrimSpace(orgUUID),
	}
	if id.AccountUUID == "" || id.OrganizationUUID == "" {
		return accountMoveIdentity{}, false
	}
	return id, true
}

func (id accountMoveIdentity) loginKey() string {
	return "login:" + id.AccountUUID + ":" + id.OrganizationUUID
}

func approvedMoveKey(src, dst accountMoveIdentity) string {
	return src.loginKey() + ">" + dst.loginKey()
}

type knownAccountEntry struct {
	Organizations map[string]json.RawMessage `json:"organizations"`
}

func extractIdentitiesFromGlobalConfigMap(top map[string]json.RawMessage) []accountMoveIdentity {
	if len(top) == 0 {
		return nil
	}
	var out []accountMoveIdentity

	if rawAcct, ok := top["oauthAccount"]; ok {
		trimmed := bytes.TrimSpace(rawAcct)
		if len(trimmed) > 0 && string(trimmed) != "null" {
			var acct OAuthAccount
			if json.Unmarshal(trimmed, &acct) == nil {
				if id, ok := newAccountMoveIdentity(acct.AccountUUID, acct.OrganizationUUID); ok {
					out = append(out, id)
				}
			}
		}
	}

	if rawKnown, ok := top["knownAccounts"]; ok {
		trimmed := bytes.TrimSpace(rawKnown)
		if len(trimmed) > 0 && string(trimmed) != "null" {
			var known map[string]json.RawMessage
			if json.Unmarshal(trimmed, &known) == nil {
				for acctUUID, rawEntry := range known {
					var entry knownAccountEntry
					if json.Unmarshal(rawEntry, &entry) != nil {
						continue
					}
					for orgUUID := range entry.Organizations {
						if id, ok := newAccountMoveIdentity(acctUUID, orgUUID); ok {
							out = append(out, id)
						}
					}
				}
			}
		}
	}

	return out
}

func identityFromSnapshot(snap *Snapshot) (accountMoveIdentity, bool) {
	if snap == nil || snap.IsAPIKeyMode() {
		return accountMoveIdentity{}, false
	}
	acct := snap.ParseAccount()
	oauth, _ := snap.ParseOAuth()

	sub := strings.TrimSpace(snap.Subject)
	if sub == "" {
		sub = strings.TrimSpace(oauth.AccountUUID)
	}
	if sub == "" {
		sub = strings.TrimSpace(acct.AccountUUID)
	}

	org := strings.TrimSpace(snap.OrgID)
	if org == "" {
		org = strings.TrimSpace(oauth.OrganizationUUID)
	}
	if org == "" {
		org = strings.TrimSpace(acct.OrganizationUUID)
	}

	return newAccountMoveIdentity(sub, org)
}

func sortAccountMoveIdentities(ids []accountMoveIdentity) {
	sort.Slice(ids, func(i, j int) bool {
		if ids[i].AccountUUID != ids[j].AccountUUID {
			return ids[i].AccountUUID < ids[j].AccountUUID
		}
		return ids[i].OrganizationUUID < ids[j].OrganizationUUID
	})
}

func (p *Provider) collectAccountMoveIdentities(
	accounts []store.AccountRecord,
	live *LiveCredentials,
	extraSnaps ...*Snapshot,
) []accountMoveIdentity {
	seen := make(map[accountMoveIdentity]struct{}, len(accounts)+len(extraSnaps)+1)
	add := func(accountUUID, orgUUID string) {
		if id, ok := newAccountMoveIdentity(accountUUID, orgUUID); ok {
			seen[id] = struct{}{}
		}
	}

	for _, rec := range accounts {
		if strings.EqualFold(rec.AuthMethod, AuthMethodAPIKey) {
			continue
		}
		sub := strings.TrimSpace(rec.Subject)
		org := strings.TrimSpace(rec.OrgID)
		if (sub == "" || org == "") && p != nil && p.vault != nil {
			if snap, err := p.readSnapshot(rec.ID); err == nil {
				if id, ok := identityFromSnapshot(snap); ok {
					seen[id] = struct{}{}
					continue
				}
			}
		}
		add(sub, org)
	}

	if live != nil {
		add(live.EffectiveSubject(), live.EffectiveOrgID())
		add(live.Account.AccountUUID, live.Account.OrganizationUUID)
		add(live.OAuth.AccountUUID, live.OAuth.OrganizationUUID)
	}

	for _, snap := range extraSnaps {
		if id, ok := identityFromSnapshot(snap); ok {
			seen[id] = struct{}{}
		}
	}

	out := make([]accountMoveIdentity, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sortAccountMoveIdentities(out)
	return out
}

// mergeApprovedAccountMovesIntoMap ensures top["approvedAccountMoves"] contains
// "login:<src_uuid>:<src_org>>login:<dst_uuid>:<dst_org>": true for every
// ordered pair of distinct valid identities across extraIdentities and top's
// oauthAccount and knownAccounts. Existing approvedAccountMoves entries and
// all unrelated top-level keys are preserved.
//
// Returns true iff top["approvedAccountMoves"] changed.
func mergeApprovedAccountMovesIntoMap(top map[string]json.RawMessage, extraIdentities []accountMoveIdentity) bool {
	if top == nil {
		return false
	}
	seen := make(map[accountMoveIdentity]struct{}, len(extraIdentities)+2)
	for _, id := range extraIdentities {
		if id, ok := newAccountMoveIdentity(id.AccountUUID, id.OrganizationUUID); ok {
			seen[id] = struct{}{}
		}
	}
	for _, id := range extractIdentitiesFromGlobalConfigMap(top) {
		seen[id] = struct{}{}
	}
	if len(seen) < 2 {
		return false
	}

	ids := make([]accountMoveIdentity, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sortAccountMoveIdentities(ids)

	moves := make(map[string]json.RawMessage)
	hadObject := false
	if rawMoves, ok := top["approvedAccountMoves"]; ok {
		trimmed := bytes.TrimSpace(rawMoves)
		if len(trimmed) > 0 && string(trimmed) != "null" {
			if err := json.Unmarshal(trimmed, &moves); err == nil && moves != nil {
				hadObject = true
			} else {
				moves = make(map[string]json.RawMessage)
			}
		}
	}

	changed := !hadObject
	trueJSON := json.RawMessage("true")
	for i, src := range ids {
		for j, dst := range ids {
			if i == j {
				continue
			}
			key := approvedMoveKey(src, dst)
			if cur, exists := moves[key]; !exists || string(bytes.TrimSpace(cur)) != "true" {
				moves[key] = trueJSON
				changed = true
			}
		}
	}

	if !changed {
		return false
	}
	encoded, err := json.Marshal(moves)
	if err != nil {
		return false
	}
	top["approvedAccountMoves"] = encoded
	return true
}

// mergeGlobalConfigAuthPayloadWithApprovedMoves replaces "oauthAccount" and
// "primaryApiKey" inside existingDoc (preserving all unrelated keys) and ensures
// "approvedAccountMoves" contains true entries for every directed pair of
// distinct valid (accountUuid, organizationUuid) identities across
// extraIdentities, the existing global config's oauthAccount/knownAccounts, and
// newAccount.
func mergeGlobalConfigAuthPayloadWithApprovedMoves(
	existingDoc []byte,
	newAccount json.RawMessage,
	primaryAPIKey string,
	extraIdentities []accountMoveIdentity,
) ([]byte, error) {
	top, err := parseGlobalConfigObject(existingDoc)
	if err != nil {
		return nil, err
	}

	// Capture existing oauthAccount/knownAccounts identities before replacing oauthAccount.
	combined := make([]accountMoveIdentity, 0, len(extraIdentities)+2)
	combined = append(combined, extraIdentities...)
	combined = append(combined, extractIdentitiesFromGlobalConfigMap(top)...)

	if err := setOAuthAccountInGlobalConfig(top, newAccount); err != nil {
		return nil, err
	}
	if err := setPrimaryAPIKeyInGlobalConfig(top, primaryAPIKey); err != nil {
		return nil, err
	}

	prevMoves, hadPrevMoves := top["approvedAccountMoves"]
	changedMoves := mergeApprovedAccountMovesIntoMap(top, combined)

	encoded, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode global config: %w", err)
	}
	if changedMoves && int64(len(encoded)+1) > maxCredFileBytes {
		// Never bloat ~/.claude.json past subhop's own read limit; fall back to
		// updating auth fields while preserving any pre-existing approvedAccountMoves.
		if hadPrevMoves {
			top["approvedAccountMoves"] = prevMoves
		} else {
			delete(top, "approvedAccountMoves")
		}
		encoded, err = json.MarshalIndent(top, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("encode global config: %w", err)
		}
	}
	return append(encoded, '\n'), nil
}

// mergeGlobalConfigPayloadWithApprovedMoves replaces "oauthAccount" inside
// existingDoc (clearing any stale primaryApiKey while preserving all unrelated
// keys) and populates "approvedAccountMoves".
func mergeGlobalConfigPayloadWithApprovedMoves(
	existingDoc []byte,
	newAccount json.RawMessage,
	extraIdentities []accountMoveIdentity,
) ([]byte, error) {
	return mergeGlobalConfigAuthPayloadWithApprovedMoves(existingDoc, newAccount, "", extraIdentities)
}

// mergeApprovedAccountMovesPayload updates ONLY "approvedAccountMoves" in
// existingDoc when at least one required directed pair is missing or not true.
// Returns (nil, false, nil) when no changes are needed so callers avoid
// unnecessary disk rewrites.
func mergeApprovedAccountMovesPayload(existingDoc []byte, extraIdentities []accountMoveIdentity) ([]byte, bool, error) {
	top, err := parseGlobalConfigObject(existingDoc)
	if err != nil {
		return nil, false, err
	}
	if !mergeApprovedAccountMovesIntoMap(top, extraIdentities) {
		return nil, false, nil
	}
	encoded, err := json.MarshalIndent(top, "", "  ")
	if err != nil {
		return nil, false, fmt.Errorf("encode global config: %w", err)
	}
	if int64(len(encoded)+1) > maxCredFileBytes {
		return nil, false, fmt.Errorf("global config with approvedAccountMoves exceeds max size %d bytes", maxCredFileBytes)
	}
	return append(encoded, '\n'), true, nil
}

// autoApproveMovesEnabled reports whether automatic ~/.claude.json
// approvedAccountMoves population is enabled for this provider. When a
// config.json exists on disk, it re-reads the effective setting (including
// SUBHOP_CLAUDE_AUTO_APPROVE_MOVES) so long-running daemons honor live toggles.
func (p *Provider) autoApproveMovesEnabled() bool {
	if p == nil {
		return false
	}
	if p.paths.ConfigFile != "" {
		if _, err := os.Stat(p.paths.ConfigFile); err == nil {
			if loaded, lerr := config.LoadSettings(p.paths.ConfigFile); lerr == nil {
				return loaded.ClaudeAutoApproveMoves
			}
		}
	}
	return p.settings.ClaudeAutoApproveMoves
}

// SyncLocalConfig implements provider.AccountSyncProvider by ensuring
// ~/.claude.json approvedAccountMoves includes all directed pairs across saved
// Claude accounts and existing ~/.claude.json identities.
func (p *Provider) SyncLocalConfig(ctx context.Context) error {
	return p.SyncApprovedAccountMoves(ctx)
}

// SyncApprovedAccountMoves updates ~/.claude.json approvedAccountMoves so every
// ordered pair of distinct saved Claude accounts and existing ~/.claude.json
// identities is approved. It is a no-op (zero disk writes) when disabled via
// settings or when all pairs are already present and true.
func (p *Provider) SyncApprovedAccountMoves(ctx context.Context) error {
	if !p.autoApproveMovesEnabled() {
		return nil
	}
	toolLock, err := lock.AcquireFile(ctx, p.paths.ToolLock, p.lockTimeout)
	if err != nil {
		return fmt.Errorf("acquire tool lock: %w", err)
	}
	defer func() { _ = toolLock.Unlock() }()

	reg, err := p.vault.LoadRegistry()
	if err != nil {
		return err
	}
	return p.syncApprovedAccountMovesWithToolLock(ctx, reg.AccountsForProvider(ProviderName))
}

func (p *Provider) syncApprovedAccountMovesWithToolLock(ctx context.Context, accounts []store.AccountRecord) error {
	if !p.autoApproveMovesEnabled() {
		return nil
	}
	cp := p.claudePaths()
	cfgLock, err := lock.AcquireProperLock(
		ctx,
		lock.ClaudeGlobalConfigLockDir(cp.GlobalConfig),
		lock.ClaudeConfigLockOptions(p.lockTimeout),
	)
	if err != nil {
		return fmt.Errorf("acquire claude config lock: %w", err)
	}
	defer func() { _ = cfgLock.Unlock() }()

	if isLockLost(cfgLock) {
		return lock.ErrLockLost
	}
	return p.syncApprovedAccountMovesLocked(cp, accounts, nil, func() bool { return isLockLost(cfgLock) })
}

func (p *Provider) syncApprovedAccountMovesLocked(
	cp ClaudePaths,
	accounts []store.AccountRecord,
	live *LiveCredentials,
	lockLost func() bool,
	extraSnaps ...*Snapshot,
) error {
	if !p.autoApproveMovesEnabled() {
		return nil
	}
	if lockLost != nil && lockLost() {
		return lock.ErrLockLost
	}
	prevCfgMtimeMs := store.FileMtimeMilli(cp.GlobalConfig)
	existingCfg, _, err := readFileIfPresent(cp.GlobalConfig)
	if err != nil {
		return fmt.Errorf("read live global config: %w", err)
	}
	identities := p.collectAccountMoveIdentities(accounts, live, extraSnaps...)
	merged, changed, err := mergeApprovedAccountMovesPayload(existingCfg, identities)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	if lockLost != nil && lockLost() {
		return lock.ErrLockLost
	}
	if err := p.writeFileAtomicAdvance(cp.GlobalConfig, merged, 0o600, prevCfgMtimeMs); err != nil {
		return fmt.Errorf("write global config approvedAccountMoves: %w", err)
	}
	return nil
}
