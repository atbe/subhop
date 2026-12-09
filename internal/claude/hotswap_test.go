package claude

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func TestClaudeSwitchCommitBarrierMtimeAndProfileFetchedAt(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()
	exp := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	fixedNow := time.Date(2026, 4, 15, 12, 0, 0, 0, time.UTC)
	te.prov.now = func() time.Time { return fixedNow }

	// Seed Account A and capture it.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-A_LIVE", "sk-ant-ort01-A_REF", "uuid-a", "org-a", "a@example.com", "max", exp, 0, []string{"user:profile"}),
		"mcpOAuth":      map[string]any{"srv": "keep"},
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-a",
			"organizationUuid": "org-a",
			"emailAddress":     "a@example.com",
			"profileFetchedAt": fixedNow.UnixMilli(),
		},
		"projects": map[string]any{"/repo": true},
	})
	recA, err := te.prov.CaptureLive(ctx, "acct-a")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}

	// Seed Account B and capture it.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-B_LIVE", "sk-ant-ort01-B_REF", "uuid-b", "org-b", "b@example.com", "pro", exp, 0, []string{"user:profile"}),
		"mcpOAuth":      map[string]any{"srv": "keep"},
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-b",
			"organizationUuid": "org-b",
			"emailAddress":     "b@example.com",
			"profileFetchedAt": fixedNow.UnixMilli(),
		},
		"projects": map[string]any{"/repo": true},
	})
	recB, err := te.prov.CaptureLive(ctx, "acct-b")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	cp := te.prov.claudePaths()
	prevCredMtime := store.FileMtimeMilli(cp.CredentialsFile)
	prevCfgMtime := store.FileMtimeMilli(cp.GlobalConfig)

	// Record write order on switch B -> A while preserving real mtime-advancing writes.
	var writeOrder []string
	te.prov.writeFileAtomic = func(path string, data []byte, perm os.FileMode) error {
		writeOrder = append(writeOrder, filepath.Base(path))
		_, werr := store.WriteFileAtomicAdvanceMtime(path, data, perm, store.FileMtimeMilli(path))
		return werr
	}

	res, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil || !res.Switched {
		t.Fatalf("Switch B->A: res=%+v err=%v", res, err)
	}
	if len(writeOrder) != 2 || writeOrder[0] != ".credentials.json" || writeOrder[1] != ".claude.json" {
		t.Fatalf("expected commit-barrier order [.credentials.json, .claude.json], got %v", writeOrder)
	}

	// Restore default writer so provider exercises store.WriteFileAtomicAdvanceMtime directly.
	te.prov.writeFileAtomic = store.WriteFileAtomic

	afterCredMtime := store.FileMtimeMilli(cp.CredentialsFile)
	afterCfgMtime := store.FileMtimeMilli(cp.GlobalConfig)
	if afterCredMtime <= prevCredMtime {
		t.Fatalf("credentials mtime did not advance: %d <= %d", afterCredMtime, prevCredMtime)
	}
	if afterCfgMtime <= prevCfgMtime {
		t.Fatalf("global config mtime did not advance: %d <= %d", afterCfgMtime, prevCfgMtime)
	}

	cfgBytes, _ := os.ReadFile(cp.GlobalConfig)
	acctAfterA, rawAcctAfterA, err := extractOAuthAccount(cfgBytes)
	if err != nil {
		t.Fatalf("extractOAuthAccount: %v", err)
	}
	fetchedA := extractProfileFetchedAt(rawAcctAfterA)
	if acctAfterA.AccountUUID != "uuid-a" || fetchedA <= fixedNow.UnixMilli() {
		t.Fatalf("expected bumped profileFetchedAt > %d for uuid-a, got uuid=%q fetchedAt=%d", fixedNow.UnixMilli(), acctAfterA.AccountUUID, fetchedA)
	}

	reg, _ := te.vault.LoadRegistry()
	if gen := reg.ActiveGen(ProviderName); gen != 1 {
		t.Fatalf("ActivationGen after switch = %d, want 1", gen)
	}

	// Clean no-op (both creds and oauthAccount match) must not switch or bump ActivationGen.
	noopRes, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil || noopRes.Switched {
		t.Fatalf("expected benign no-op, got res=%+v err=%v", noopRes, err)
	}
	reg, _ = te.vault.LoadRegistry()
	if gen := reg.ActiveGen(ProviderName); gen != 1 {
		t.Fatalf("no-op unexpectedly bumped ActivationGen to %d", gen)
	}

	// Same-account forced re-activation (re-login) MUST bump profileFetchedAt, mtime, and ActivationGen
	// even with a frozen wall clock so Claude's watch key (accountUuid|profileFetchedAt) changes.
	forceRes, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{Force: true})
	if err != nil || !forceRes.Switched {
		t.Fatalf("forced same-account switch: res=%+v err=%v", forceRes, err)
	}
	cfgBytes2, _ := os.ReadFile(cp.GlobalConfig)
	_, rawAcctForce, _ := extractOAuthAccount(cfgBytes2)
	fetchedForce := extractProfileFetchedAt(rawAcctForce)
	if fetchedForce <= fetchedA {
		t.Fatalf("same-account re-activation did not bump profileFetchedAt: %d <= %d", fetchedForce, fetchedA)
	}
	if store.FileMtimeMilli(cp.GlobalConfig) <= afterCfgMtime {
		t.Fatalf("same-account re-activation did not advance global config mtime")
	}
	reg, _ = te.vault.LoadRegistry()
	if gen := reg.ActiveGen(ProviderName); gen != 2 {
		t.Fatalf("ActivationGen after forced same-account re-activation = %d, want 2", gen)
	}

	// Hardened no-op: if credentials match A but ~/.claude.json drifted to B's oauthAccount,
	// Switch(A) MUST NOT short-circuit as a no-op; it must repair ~/.claude.json.
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-b",
			"organizationUuid": "org-b",
			"emailAddress":     "b@example.com",
			"profileFetchedAt": fetchedForce,
		},
	})
	repairRes, err := te.prov.Switch(ctx, recA.ID, provider.SwitchOptions{})
	if err != nil || !repairRes.Switched {
		t.Fatalf("expected metadata-drift repair switch, got res=%+v err=%v", repairRes, err)
	}
	cfgBytes3, _ := os.ReadFile(cp.GlobalConfig)
	repairedAcct, repairedRaw, _ := extractOAuthAccount(cfgBytes3)
	if repairedAcct.AccountUUID != "uuid-a" || extractProfileFetchedAt(repairedRaw) <= fetchedForce {
		t.Fatalf("metadata drift not repaired: acct=%+v fetchedAt=%d", repairedAcct, extractProfileFetchedAt(repairedRaw))
	}
	_ = recB
}

func TestClaudeDoctorHotSwapEnvAndMetadataParity(t *testing.T) {
	te := newTestEnv(t)
	ctx := context.Background()
	exp := time.Date(2026, 5, 1, 0, 0, 0, 0, time.UTC).UnixMilli()

	// Seed matching creds + config.
	te.writeLiveCreds(t, map[string]any{
		"claudeAiOauth": makeOAuthMap("sk-ant-oat01-DOC_A", "sk-ant-ort01-DOC_A", "uuid-doc-a", "org-doc-a", "doc@example.com", "max", exp, 0, []string{"user:profile"}),
	})
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-doc-a",
			"organizationUuid": "org-doc-a",
			"emailAddress":     "doc@example.com",
		},
	})

	findCheck := func(checks []provider.DoctorCheck, name string) (provider.DoctorCheck, bool) {
		for _, c := range checks {
			if c.Name == name {
				return c, true
			}
		}
		return provider.DoctorCheck{}, false
	}

	// 1. Clean env (including official https://api.anthropic.com) -> ok.
	envMap := map[string]string{
		"ANTHROPIC_BASE_URL": "https://api.anthropic.com",
	}
	te.prov.envLookup = func(k string) (string, bool) {
		v, ok := envMap[k]
		return v, ok
	}
	checks := te.prov.Doctor(ctx, store.NewRegistry())
	c, ok := findCheck(checks, "claude.hotswap_env")
	if !ok || c.Status != "ok" {
		t.Fatalf("expected claude.hotswap_env ok for official base URL, got %+v (found=%v)", c, ok)
	}
	pCheck, ok := findCheck(checks, "claude.metadata_parity")
	if !ok || pCheck.Status != "ok" {
		t.Fatalf("expected claude.metadata_parity ok, got %+v (found=%v)", pCheck, ok)
	}

	// 2. Conflicting env vars -> warn listing names ONLY, never leaking secret values.
	secretToken := "sk-ant-oat01-SUPER_SECRET_DO_NOT_LEAK"
	secretKey := "sk-ant-api03-SECRET_KEY_DO_NOT_LEAK"
	envMap["CLAUDE_CODE_OAUTH_TOKEN"] = secretToken
	envMap["ANTHROPIC_API_KEY"] = secretKey
	envMap["ANTHROPIC_BASE_URL"] = "http://127.0.0.1:18080"

	// Also introduce metadata mismatch between creds and global config.
	te.writeLiveConfig(t, map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      "uuid-different",
			"organizationUuid": "org-doc-a",
			"emailAddress":     "other@example.com",
		},
	})

	checks = te.prov.Doctor(ctx, store.NewRegistry())
	c, ok = findCheck(checks, "claude.hotswap_env")
	if !ok || c.Status != "warn" {
		t.Fatalf("expected claude.hotswap_env warn, got %+v", c)
	}
	for _, wantName := range []string{"CLAUDE_CODE_OAUTH_TOKEN", "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"} {
		if !strings.Contains(c.Detail, wantName) {
			t.Fatalf("expected %s in detail %q", wantName, c.Detail)
		}
	}
	if strings.Contains(c.Detail, secretToken) || strings.Contains(c.Detail, secretKey) {
		t.Fatalf("doctor check leaked secret env value: %q", c.Detail)
	}

	pCheck, ok = findCheck(checks, "claude.metadata_parity")
	if !ok || pCheck.Status != "warn" {
		t.Fatalf("expected claude.metadata_parity warn on uuid mismatch, got %+v", pCheck)
	}
}
