package claude

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/lock"
	"github.com/atbe/subhop/internal/store"
)

const (
	// claudeDisableAccountDialogEnv is the Claude Code user-settings env var that
	// suppresses the interactive "This session belongs to another account" modal
	// when a running session transitions across account boundaries (including
	// OAuth <-> API-key switches, which ~/.claude.json approvedAccountMoves does
	// not cover because Claude Code restricts approvedAccountMoves to login-to-login).
	claudeDisableAccountDialogEnv = "CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG"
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

func marshalJSONNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func marshalJSONIndentNoEscapeHTML(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// isDisableAccountDialogEnabledValue reports whether a settings.json env entry
// enables CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG using Claude Code's boolean env
// semantics ("1", "true", "yes", "on", case-insensitive).
func isDisableAccountDialogEnabledValue(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return false
	}
	var val string
	if err := json.Unmarshal(trimmed, &val); err != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

// hasExplicitSettingsEnvString reports whether raw is a non-empty JSON string.
// Used so subhop respects an explicit user choice (including an explicit "0"
// or "false" opt-out) instead of overwriting it on every sync.
func hasExplicitSettingsEnvString(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return false
	}
	var val string
	if err := json.Unmarshal(trimmed, &val); err != nil {
		return false
	}
	return strings.TrimSpace(val) != ""
}

// readSettingsFileFollowReadOnly reads a symlinked settings.json target for
// read-only inspection (bounded by maxCredFileBytes and restricted to regular
// target files). It is never used for writes.
func readSettingsFileFollowReadOnly(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("symlink target is not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCredFileBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxCredFileBytes {
		return nil, fmt.Errorf("settings.json exceeds max size %d bytes", maxCredFileBytes)
	}
	return data, nil
}

// settingsHasDisableAccountDialog reports whether a Claude settings.json
// document enables env.CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG.
func settingsHasDisableAccountDialog(docBytes []byte) (bool, error) {
	top, err := parseGlobalConfigObject(docBytes)
	if err != nil {
		return false, fmt.Errorf("parse settings.json: %w", err)
	}
	rawEnv, ok := top["env"]
	if !ok {
		return false, nil
	}
	trimmed := bytes.TrimSpace(rawEnv)
	if len(trimmed) == 0 || string(trimmed) == "null" {
		return false, nil
	}
	var envMap map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &envMap); err != nil {
		return false, fmt.Errorf("parse settings.json env: %w", err)
	}
	if envMap == nil {
		return false, nil
	}
	rawVal, exists := envMap[claudeDisableAccountDialogEnv]
	if !exists {
		return false, nil
	}
	return isDisableAccountDialogEnabledValue(rawVal), nil
}

// mergeSettingsDisableAccountDialogPayload ensures settings.json sets
// env.CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG to "1" when unset/empty/null while
// preserving all other top-level settings, env entries, and any explicit
// non-empty user string value. Returns (nil, false, nil) when no write is
// needed so callers avoid unnecessary disk rewrites.
func mergeSettingsDisableAccountDialogPayload(existingDoc []byte) ([]byte, bool, error) {
	top, err := parseGlobalConfigObject(existingDoc)
	if err != nil {
		return nil, false, fmt.Errorf("parse settings.json: %w", err)
	}
	envMap := make(map[string]json.RawMessage)
	if rawEnv, ok := top["env"]; ok {
		trimmed := bytes.TrimSpace(rawEnv)
		if len(trimmed) > 0 && string(trimmed) != "null" {
			if err := json.Unmarshal(trimmed, &envMap); err != nil {
				return nil, false, fmt.Errorf("parse settings.json env: %w", err)
			}
			if envMap == nil {
				envMap = make(map[string]json.RawMessage)
			}
		}
	}
	if cur, exists := envMap[claudeDisableAccountDialogEnv]; exists && hasExplicitSettingsEnvString(cur) {
		return nil, false, nil
	}
	envMap[claudeDisableAccountDialogEnv] = json.RawMessage(`"1"`)
	encodedEnv, err := marshalJSONNoEscapeHTML(envMap)
	if err != nil {
		return nil, false, fmt.Errorf("encode settings.json env: %w", err)
	}
	top["env"] = encodedEnv
	encoded, err := marshalJSONIndentNoEscapeHTML(top)
	if err != nil {
		return nil, false, fmt.Errorf("encode settings.json: %w", err)
	}
	if int64(len(encoded)) > maxCredFileBytes {
		return nil, false, fmt.Errorf("settings.json with %s exceeds max size %d bytes", claudeDisableAccountDialogEnv, maxCredFileBytes)
	}
	return encoded, true, nil
}

// autoApproveMovesEnabled reports whether automatic Claude account-move
// approval (~/.claude.json approvedAccountMoves and settings.json
// env.CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG) is enabled for this provider. When a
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
// Claude OAuth accounts and existing ~/.claude.json identities, and that
// settings.json sets env.CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG="1".
func (p *Provider) SyncLocalConfig(ctx context.Context) error {
	return p.SyncApprovedAccountMoves(ctx)
}

// needsApprovedAccountMovesSync performs a fast lock-free read-only check so
// periodic callers (like `subhop auto tick`) avoid acquiring ToolLock and
// Claude's `~/.claude.json.lock` when both files are already up to date.
// Any missing entry, parse error, or unreadable path returns true so the full
// locked path runs authoritatively and surfaces errors cleanly.
func (p *Provider) needsApprovedAccountMovesSync(cp ClaudePaths, accounts []store.AccountRecord) bool {
	existingCfg, _, err := readFileIfPresent(cp.GlobalConfig)
	if err != nil {
		return true
	}
	identities := p.collectAccountMoveIdentities(accounts, nil)
	if _, changed, err := mergeApprovedAccountMovesPayload(existingCfg, identities); err != nil || changed {
		return true
	}

	if info, err := os.Lstat(cp.SettingsFile); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			raw, rerr := readSettingsFileFollowReadOnly(cp.SettingsFile)
			if rerr != nil {
				return true
			}
			_, changed, merr := mergeSettingsDisableAccountDialogPayload(raw)
			return merr != nil || changed
		}
		if !info.Mode().IsRegular() {
			return true
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return true
	}
	existingSettings, _, err := readFileIfPresent(cp.SettingsFile)
	if err != nil {
		return true
	}
	_, changed, err := mergeSettingsDisableAccountDialogPayload(existingSettings)
	return err != nil || changed
}

// SyncApprovedAccountMoves updates ~/.claude.json approvedAccountMoves and
// settings.json env.CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG so running Claude Code
// sessions do not stall on the account-mismatch modal during OAuth <-> OAuth or
// OAuth <-> API-key switches. It is a no-op (zero locks, zero disk writes) when
// disabled via settings or when all entries are already present.
func (p *Provider) SyncApprovedAccountMoves(ctx context.Context) error {
	if !p.autoApproveMovesEnabled() {
		return nil
	}
	if reg, err := p.vault.LoadRegistry(); err == nil && reg != nil {
		if !p.needsApprovedAccountMovesSync(p.claudePaths(), reg.AccountsForProvider(ProviderName)) {
			return nil
		}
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

func (p *Provider) syncDisableAccountDialogLocked(cp ClaudePaths, lockLost func() bool) error {
	if !p.autoApproveMovesEnabled() {
		return nil
	}
	return p.syncDisableAccountDialogBodyLocked(cp, lockLost)
}

func (p *Provider) syncDisableAccountDialogBodyLocked(cp ClaudePaths, lockLost func() bool) error {
	if lockLost != nil && lockLost() {
		return lock.ErrLockLost
	}
	perm := os.FileMode(0o600)
	if info, err := os.Lstat(cp.SettingsFile); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			// Never write through a symlink, but if the dotfile-managed target
			// already sets CLAUDE_CODE_DISABLE_ACCOUNT_DIALOG, succeed quietly
			// instead of warning on every tick or switch.
			if raw, rerr := readSettingsFileFollowReadOnly(cp.SettingsFile); rerr == nil {
				if _, changed, merr := mergeSettingsDisableAccountDialogPayload(raw); merr == nil && !changed {
					return nil
				}
			}
			return errors.New("settings.json is a symlink; refusing to modify")
		}
		if !info.Mode().IsRegular() {
			return errors.New("settings.json is not a regular file; refusing to modify")
		}
		if mode := info.Mode().Perm(); mode != 0 {
			perm = mode
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat live settings.json: %w", err)
	}
	prevMtimeMs := store.FileMtimeMilli(cp.SettingsFile)
	existingSettings, _, err := readFileIfPresent(cp.SettingsFile)
	if err != nil {
		return fmt.Errorf("read live settings.json: %w", err)
	}
	merged, changed, err := mergeSettingsDisableAccountDialogPayload(existingSettings)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}
	if lockLost != nil && lockLost() {
		return lock.ErrLockLost
	}
	if err := p.writeFileAtomicAdvance(cp.SettingsFile, merged, perm, prevMtimeMs); err != nil {
		return fmt.Errorf("write settings.json %s: %w", claudeDisableAccountDialogEnv, err)
	}
	return nil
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
	var cfgErr error
	prevCfgMtimeMs := store.FileMtimeMilli(cp.GlobalConfig)
	existingCfg, _, err := readFileIfPresent(cp.GlobalConfig)
	if err != nil {
		cfgErr = fmt.Errorf("read live global config: %w", err)
	} else {
		identities := p.collectAccountMoveIdentities(accounts, live, extraSnaps...)
		merged, changed, mergeErr := mergeApprovedAccountMovesPayload(existingCfg, identities)
		if mergeErr != nil {
			cfgErr = mergeErr
		} else if changed {
			if lockLost != nil && lockLost() {
				return lock.ErrLockLost
			}
			if werr := p.writeFileAtomicAdvance(cp.GlobalConfig, merged, 0o600, prevCfgMtimeMs); werr != nil {
				cfgErr = fmt.Errorf("write global config approvedAccountMoves: %w", werr)
			}
		}
	}

	settingsErr := p.syncDisableAccountDialogBodyLocked(cp, lockLost)
	if errors.Is(settingsErr, lock.ErrLockLost) {
		return lock.ErrLockLost
	}
	return errors.Join(cfgErr, settingsErr)
}
