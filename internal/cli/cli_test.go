package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

const (
	canaryClaudeToken  = "sk-ant-oat01-CANARY_SECRET_ACCESS_TOKEN_99999"
	canaryGoogleToken  = "ya29.CANARY_GOOGLE_ACCESS_TOKEN_88888"
	canaryGoogleRefr   = "1//CANARY_GOOGLE_REFRESH_TOKEN_77777"
	canaryBearerSecret = "Bearer sk-ant-oat01-CANARY_BEARER_66666"
)

type fakeProvider struct {
	mu               sync.Mutex
	name             string
	vault            *store.Vault
	supportsRun      bool
	live             provider.LiveIdentity
	captureRec       store.AccountRecord
	captureSnap      []byte
	loginRec         store.AccountRecord
	loginSnap        []byte
	quotas           map[string]provider.QuotaSnapshot
	quotaErr         map[string]error
	quotaFn          func(store.AccountRecord) (provider.QuotaSnapshot, error)
	doctorChecks     []provider.DoctorCheck
	runExitCode      int
	runAccountID     string
	runArgs          []string
	runShareHist     bool
	recoveredJournal bool
	switchErr        error
	beforeSwitch     func()
	lastSwitchOpts   provider.SwitchOptions
	lastLoginOpts    provider.LoginOptions
}

var _ provider.Provider = (*fakeProvider)(nil)

func (f *fakeProvider) Name() string { return f.name }

func (f *fakeProvider) InspectLive(_ context.Context, _ []store.AccountRecord) (provider.LiveIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.live, nil
}

func (f *fakeProvider) CaptureLive(_ context.Context, alias string) (store.AccountRecord, error) {
	rec := f.captureRec
	if alias != "" {
		rec.Alias = alias
	}
	if rec.Provider == "" {
		rec.Provider = f.name
	}
	if len(f.captureSnap) > 0 {
		if err := f.vault.WriteSnapshot(f.name, rec.ID, f.captureSnap); err != nil {
			return store.AccountRecord{}, err
		}
	}
	reg, err := f.vault.LoadRegistry()
	if err != nil {
		return store.AccountRecord{}, err
	}
	reg.UpsertAccount(rec)
	reg.SetActive(f.name, rec.ID)
	if err := f.vault.SaveRegistry(reg); err != nil {
		return store.AccountRecord{}, err
	}
	f.live.Found = true
	f.live.MatchedID = rec.ID
	f.live.Email = rec.Email
	return rec, nil
}

func (f *fakeProvider) Switch(_ context.Context, targetID string, opts provider.SwitchOptions) (provider.SwitchResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beforeSwitch != nil {
		f.beforeSwitch()
	}
	f.lastSwitchOpts = opts
	if f.switchErr != nil {
		return provider.SwitchResult{}, f.switchErr
	}
	reg, err := f.vault.LoadRegistry()
	if err != nil {
		return provider.SwitchResult{}, err
	}
	rec, ok := reg.FindAccount(f.name, targetID)
	if !ok {
		return provider.SwitchResult{}, fmt.Errorf("account %s not found", targetID)
	}
	toDesc := accountDisplayName(rec.Alias, rec.Email, rec.ID)
	if opts.ExpectVaultActiveID != "" && reg.Providers[f.name].ActiveID != opts.ExpectVaultActiveID {
		return provider.SwitchResult{
			Provider: f.name,
			Switched: false,
			ToID:     targetID,
			ToDesc:   toDesc,
		}, nil
	}
	curID := f.live.MatchedID
	if curID == "" {
		curID = reg.Providers[f.name].ActiveID
	}
	if opts.ExpectLiveID != "" && (!f.live.Found || f.live.MatchedID != opts.ExpectLiveID) {
		return provider.SwitchResult{
			Provider: f.name,
			Switched: false,
			FromID:   f.live.MatchedID,
			ToID:     targetID,
			ToDesc:   toDesc,
		}, nil
	}
	if curID == targetID && !f.live.KeyringFileDrift {
		return provider.SwitchResult{
			Provider: f.name,
			Switched: false,
			FromID:   curID,
			ToID:     targetID,
			ToDesc:   toDesc,
		}, nil
	}
	fromDesc := curID
	if prev, ok := reg.FindAccount(f.name, curID); ok {
		fromDesc = accountDisplayName(prev.Alias, prev.Email, prev.ID)
	}
	if !opts.DryRun {
		reg.SetActive(f.name, targetID)
		if err := f.vault.SaveRegistry(reg); err != nil {
			return provider.SwitchResult{}, err
		}
		f.live.Found = true
		f.live.MatchedID = targetID
		f.live.Email = rec.Email
		f.live.KeyringFileDrift = false
	}
	return provider.SwitchResult{
		Provider: f.name,
		Switched: true,
		FromID:   curID,
		FromDesc: fromDesc,
		ToID:     targetID,
		ToDesc:   toDesc,
	}, nil
}

func (f *fakeProvider) Login(_ context.Context, opts provider.LoginOptions) (store.AccountRecord, error) {
	f.lastLoginOpts = opts
	rec := f.loginRec
	if opts.Alias != "" {
		rec.Alias = opts.Alias
	}
	if opts.GCP {
		rec.AuthMethod = "gcp"
		rec.ProjectID = opts.ProjectID
		rec.Region = opts.Region
	}
	if len(f.loginSnap) > 0 {
		if err := f.vault.WriteSnapshot(f.name, rec.ID, f.loginSnap); err != nil {
			return store.AccountRecord{}, err
		}
	}
	reg, err := f.vault.LoadRegistry()
	if err != nil {
		return store.AccountRecord{}, err
	}
	reg.UpsertAccount(rec)
	if opts.Activate {
		reg.SetActive(f.name, rec.ID)
		f.live.Found = true
		f.live.MatchedID = rec.ID
	}
	if err := f.vault.SaveRegistry(reg); err != nil {
		return store.AccountRecord{}, err
	}
	return rec, nil
}

func (f *fakeProvider) FetchQuota(_ context.Context, acct store.AccountRecord, _ bool) (provider.QuotaSnapshot, error) {
	if f.quotaFn != nil {
		return f.quotaFn(acct)
	}
	if err, ok := f.quotaErr[acct.ID]; ok {
		return provider.QuotaSnapshot{}, err
	}
	if q, ok := f.quotas[acct.ID]; ok {
		return q, nil
	}
	return provider.QuotaSnapshot{}, errors.New("no quota fixture")
}

func (f *fakeProvider) RecoverJournal(_ context.Context, _ store.JournalEntry) error {
	f.recoveredJournal = true
	return f.vault.CommitJournalFor(f.name)
}

func (f *fakeProvider) RebuildAccountFromSnapshot(id string, plaintext []byte) (store.AccountRecord, error) {
	var doc struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Alias string `json:"alias"`
	}
	if err := json.Unmarshal(plaintext, &doc); err != nil {
		return store.AccountRecord{}, err
	}
	if doc.ID != "" {
		id = doc.ID
	}
	return store.AccountRecord{
		ID:          id,
		Provider:    f.name,
		Email:       doc.Email,
		Alias:       doc.Alias,
		Fingerprint: store.SHA256Hex(plaintext),
	}, nil
}

func (f *fakeProvider) Doctor(_ context.Context, _ *store.Registry) []provider.DoctorCheck {
	return f.doctorChecks
}

func (f *fakeProvider) SupportsRun() bool { return f.supportsRun }

func (f *fakeProvider) RunIsolated(_ context.Context, rec store.AccountRecord, args []string, shareHistory bool) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runAccountID = rec.ID
	f.runArgs = append([]string(nil), args...)
	f.runShareHist = shareHistory
	return f.runExitCode, nil
}

type testHarness struct {
	t      *testing.T
	dir    string
	app    *App
	claude *fakeProvider
	agy    *fakeProvider
	stdout *bytes.Buffer
	stderr *bytes.Buffer
	env    map[string]string
	isTTY  bool
	now    time.Time
}

func newHarness(t *testing.T) *testHarness {
	t.Helper()
	dir := t.TempDir()
	paths := config.ResolvePathsFor(dir, filepath.Join(dir, "subhop"))
	settings := config.DefaultSettings()
	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	t.Cleanup(func() { _ = vault.Close() })

	now := time.Date(2026, 12, 8, 15, 0, 0, 0, time.UTC)
	reset5h := now.Add(2*time.Hour + 15*time.Minute)
	resetWk := now.Add(75 * time.Hour)

	cl := &fakeProvider{
		name:        "claude",
		vault:       vault,
		supportsRun: true,
		live:        provider.LiveIdentity{Found: true, Source: "file", MatchedID: "cl_work", Email: "work@example.com"},
		captureRec:  store.AccountRecord{ID: "cl_adopted", Provider: "claude", Email: "adopted@example.com", Plan: "max", Fingerprint: "fp1"},
		captureSnap: []byte(`{"id":"cl_adopted","email":"adopted@example.com","accessToken":"` + canaryClaudeToken + `"}`),
		loginRec:    store.AccountRecord{ID: "cl_new", Provider: "claude", Email: "new@example.com", Plan: "pro", Fingerprint: "fp2"},
		loginSnap:   []byte(`{"id":"cl_new","email":"new@example.com","accessToken":"` + canaryClaudeToken + `"}`),
		quotas: map[string]provider.QuotaSnapshot{
			"cl_work": {
				Provider: "claude", AccountID: "cl_work", Source: "api", FetchedAt: now,
				Buckets: []provider.Bucket{
					{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 8, ResetsAt: &reset5h},
					{ID: "7d", Group: "Claude", Window: "weekly", RemainingPct: 45, ResetsAt: &resetWk},
				},
			},
			"cl_personal": {
				Provider: "claude", AccountID: "cl_personal", Source: "api", FetchedAt: now,
				Buckets: []provider.Bucket{
					{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 88, ResetsAt: &reset5h},
					{ID: "7d", Group: "Claude", Window: "weekly", RemainingPct: 92, ResetsAt: &resetWk},
				},
			},
		},
		quotaErr: map[string]error{},
		doctorChecks: []provider.DoctorCheck{
			{Name: "claude.perms", Status: "ok", Detail: "credentials file 0600"},
		},
	}

	ag := &fakeProvider{
		name:        "agy",
		vault:       vault,
		supportsRun: false,
		live:        provider.LiveIdentity{Found: true, Source: "both", MatchedID: "ag_main", Email: "main@example.com"},
		captureRec:  store.AccountRecord{ID: "ag_adopted", Provider: "agy", Email: "ag@example.com", AuthMethod: "consumer", Fingerprint: "fp3"},
		captureSnap: []byte(`{"id":"ag_adopted","email":"ag@example.com","access_token":"` + canaryGoogleToken + `","refresh_token":"` + canaryGoogleRefr + `"}`),
		loginRec:    store.AccountRecord{ID: "ag_gcp", Provider: "agy", Email: "gcp@example.com", AuthMethod: "gcp", Fingerprint: "fp4"},
		loginSnap:   []byte(`{"id":"ag_gcp","email":"gcp@example.com","access_token":"` + canaryGoogleToken + `"}`),
		quotas: map[string]provider.QuotaSnapshot{
			"ag_main": {
				Provider: "agy", AccountID: "ag_main", Source: "cli", FetchedAt: now,
				Buckets: []provider.Bucket{
					{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 5, ResetsAt: &reset5h},
					{ID: "3p-5h", Group: "Claude and GPT models", Window: "5h", RemainingPct: 70, ResetsAt: &reset5h},
				},
			},
			"ag_alt": {
				Provider: "agy", AccountID: "ag_alt", Source: "api", FetchedAt: now,
				Buckets: []provider.Bucket{
					{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 90, ResetsAt: &reset5h},
					{ID: "3p-5h", Group: "Claude and GPT models", Window: "5h", RemainingPct: 12, ResetsAt: &reset5h},
				},
			},
		},
		quotaErr: map[string]error{},
		doctorChecks: []provider.DoctorCheck{
			{Name: "agy.keyring", Status: "ok", Detail: "keyring and file in sync"},
		},
	}

	// Seed 2 claude and 2 agy accounts with canary secrets inside encrypted snapshots.
	reg := store.NewRegistry()
	for _, seed := range []struct {
		rec  store.AccountRecord
		snap string
	}{
		{
			store.AccountRecord{ID: "cl_work", Provider: "claude", Email: "work@example.com", Alias: "work", Plan: "max", Fingerprint: "fp_cw"},
			`{"id":"cl_work","email":"work@example.com","alias":"work","accessToken":"` + canaryClaudeToken + `"}`,
		},
		{
			store.AccountRecord{ID: "cl_personal", Provider: "claude", Email: "personal@example.com", Alias: "personal", Plan: "pro", Fingerprint: "fp_cp"},
			`{"id":"cl_personal","email":"personal@example.com","alias":"personal","accessToken":"` + canaryClaudeToken + `"}`,
		},
		{
			store.AccountRecord{ID: "ag_main", Provider: "agy", Email: "main@example.com", Alias: "main", AuthMethod: "consumer", Fingerprint: "fp_am"},
			`{"id":"ag_main","email":"main@example.com","alias":"main","access_token":"` + canaryGoogleToken + `","refresh_token":"` + canaryGoogleRefr + `"}`,
		},
		{
			store.AccountRecord{ID: "ag_alt", Provider: "agy", Email: "alt@example.com", Alias: "alt", AuthMethod: "gcp", ProjectID: "proj-1", Fingerprint: "fp_aa"},
			`{"id":"ag_alt","email":"alt@example.com","alias":"alt","access_token":"` + canaryGoogleToken + `","refresh_token":"` + canaryGoogleRefr + `"}`,
		},
	} {
		if err := vault.WriteSnapshot(seed.rec.Provider, seed.rec.ID, []byte(seed.snap)); err != nil {
			t.Fatalf("WriteSnapshot %s: %v", seed.rec.ID, err)
		}
		reg.UpsertAccount(seed.rec)
	}
	reg.SetActive("claude", "cl_work")
	reg.SetActive("agy", "ag_main")
	if err := vault.SaveRegistry(reg); err != nil {
		t.Fatalf("SaveRegistry: %v", err)
	}

	h := &testHarness{
		t:      t,
		dir:    dir,
		claude: cl,
		agy:    ag,
		stdout: &bytes.Buffer{},
		stderr: &bytes.Buffer{},
		env:    map[string]string{},
		now:    now,
	}
	h.app = &App{
		Paths:    paths,
		Settings: settings,
		Vault:    vault,
		Registry: provider.NewRegistry(cl, ag),
		Cache:    provider.NewUsageCache(paths.UsageCache, paths.UsageLock),
		Build: config.BuildInfo{
			Version: "v0.1.0",
			Commit:  "abcdef1234567890",
			Date:    "2026-12-08T00:00:00Z",
			GoVer:   runtime.Version(),
			OS:      runtime.GOOS,
			Arch:    runtime.GOARCH,
		},
		Stdin:  strings.NewReader(""),
		Stdout: h.stdout,
		Stderr: h.stderr,
		IsTTY:  func() bool { return h.isTTY },
		Now:    func() time.Time { return h.now },
		Getenv: func(k string) string { return h.env[k] },
	}
	return h
}

func (h *testHarness) run(args ...string) (int, string, string) {
	h.stdout.Reset()
	h.stderr.Reset()
	code := Run(context.Background(), h.app, args)
	return code, h.stdout.String(), h.stderr.String()
}

func assertNoCanaries(t *testing.T, label, out, errOut string) {
	t.Helper()
	combined := out + "\n" + errOut
	for _, secret := range []string{canaryClaudeToken, canaryGoogleToken, canaryGoogleRefr, canaryBearerSecret} {
		if strings.Contains(combined, secret) {
			t.Fatalf("%s leaked secret canary %q in output:\n%s", label, secret, combined)
		}
	}
}

func TestHelpAndVersion(t *testing.T) {
	h := newHarness(t)
	code, out, _ := h.run("--help")
	if code != 0 || !strings.Contains(out, "subhop (v0.1.0)") {
		t.Fatalf("help failed: code=%d out=%q", code, out)
	}

	code, out, _ = h.run("version")
	if code != 0 || strings.TrimSpace(out) != "subhop v0.1.0" {
		t.Fatalf("version failed: code=%d out=%q", code, out)
	}

	code, out, _ = h.run("version", "--verbose", "--json")
	if code != 0 {
		t.Fatalf("version --verbose --json failed: %d", code)
	}
	var bd BuildDetails
	if err := json.Unmarshal([]byte(out), &bd); err != nil {
		t.Fatalf("parse version json: %v", err)
	}
	if bd.Version != "v0.1.0" || bd.BinarySHA256 == "" {
		t.Fatalf("unexpected build details: %+v", bd)
	}

	code, _, errOut := h.run("unknown-subcommand")
	if code != 2 || !strings.Contains(errOut, "unknown command") {
		t.Fatalf("expected exit 2 on unknown command, got %d (%q)", code, errOut)
	}
}

func TestStatusListAndNoColor(t *testing.T) {
	h := newHarness(t)
	h.isTTY = true

	// With color enabled on TTY.
	code, out, errOut := h.run("status")
	if code != 0 || !strings.Contains(out, "\x1b[") || !strings.Contains(out, "work@example.com") {
		t.Fatalf("status TTY failed: code=%d out=%q err=%q", code, out, errOut)
	}
	assertNoCanaries(t, "status", out, errOut)

	// NO_COLOR disables ANSI escape codes even on TTY.
	h.env["NO_COLOR"] = "1"
	code, out, _ = h.run("status")
	if code != 0 || strings.Contains(out, "\x1b[") {
		t.Fatalf("NO_COLOR did not suppress ANSI: code=%d out=%q", code, out)
	}
	delete(h.env, "NO_COLOR")

	// JSON status & list.
	code, out, errOut = h.run("status", "--json")
	if code != 0 {
		t.Fatalf("status --json failed: %d %q", code, errOut)
	}
	assertNoCanaries(t, "status --json", out, errOut)
	var statusResp map[string]any
	if err := json.Unmarshal([]byte(out), &statusResp); err != nil || statusResp["ok"] != true {
		t.Fatalf("bad status json: %v %q", err, out)
	}

	code, out, errOut = h.run("list", "--provider", "claude")
	if code != 0 || !strings.Contains(out, "cl_work") && !strings.Contains(out, "work@example.com") {
		t.Fatalf("list failed: code=%d out=%q err=%q", code, out, errOut)
	}
	assertNoCanaries(t, "list", out, errOut)

	code, out, errOut = h.run("ls", "--json")
	if code != 0 {
		t.Fatalf("ls --json failed: %d", code)
	}
	assertNoCanaries(t, "ls --json", out, errOut)
}

func TestUseSwitchIdempotentPreviousDryRunAndPicker(t *testing.T) {
	h := newHarness(t)

	// Idempotent no-op exit 0 when already active.
	code, out, errOut := h.run("use", "claude", "work")
	if code != 0 || !strings.Contains(out, "already active") {
		t.Fatalf("expected benign no-op exit 0, got %d out=%q err=%q", code, out, errOut)
	}

	// Dry-run does not mutate active account.
	code, out, _ = h.run("use", "claude", "personal", "--dry-run", "--json")
	if code != 0 || !strings.Contains(out, `"dry_run": true`) {
		t.Fatalf("dry-run failed: code=%d out=%q", code, out)
	}
	if h.claude.live.MatchedID != "cl_work" {
		t.Fatalf("dry-run mutated active account to %s", h.claude.live.MatchedID)
	}

	// Real switch cl_work -> cl_personal.
	code, out, _ = h.run("use", "claude", "personal")
	if code != 0 || !strings.Contains(out, "Switched claude") || h.claude.live.MatchedID != "cl_personal" {
		t.Fatalf("switch failed: code=%d out=%q active=%s", code, out, h.claude.live.MatchedID)
	}

	// `use -` toggles back to cl_work.
	code, out, errOut = h.run("use", "claude", "-")
	if code != 0 || h.claude.live.MatchedID != "cl_work" {
		t.Fatalf("use - failed: code=%d out=%q err=%q active=%s", code, out, errOut, h.claude.live.MatchedID)
	}

	// Interactive TTY picker selects account 2 (personal).
	h.isTTY = true
	h.app.Stdin = strings.NewReader("2\n")
	code, out, errOut = h.run("use", "claude")
	if code != 0 || h.claude.live.MatchedID != "cl_personal" {
		t.Fatalf("TTY picker failed: code=%d out=%q err=%q active=%s", code, out, errOut, h.claude.live.MatchedID)
	}

	// Sync-desktop flag flows into SwitchOptions.Target="all".
	code, _, _ = h.run("switch", "agy", "alt", "--sync-desktop")
	if code != 0 || h.agy.lastSwitchOpts.Target != "all" {
		t.Fatalf("sync-desktop not passed: code=%d opts=%+v", code, h.agy.lastSwitchOpts)
	}
}

func TestAddLoginAliasRemoveAndRun(t *testing.T) {
	h := newHarness(t)

	code, out, errOut := h.run("add", "--provider", "claude", "--alias", "team", "--json")
	if code != 0 || !strings.Contains(out, `"cl_adopted"`) {
		t.Fatalf("add failed: %d out=%q err=%q", code, out, errOut)
	}
	assertNoCanaries(t, "add", out, errOut)

	code, out, errOut = h.run("login", "--provider", "agy", "--gcp", "--project", "my-proj", "--region", "us", "--alias", "paygo")
	if code != 0 || !h.agy.lastLoginOpts.GCP || h.agy.lastLoginOpts.ProjectID != "my-proj" {
		t.Fatalf("login failed: %d out=%q err=%q opts=%+v", code, out, errOut, h.agy.lastLoginOpts)
	}

	code, out, errOut = h.run("alias", "claude", "cl_adopted", "team2", "--json")
	if code != 0 || !strings.Contains(out, `"team2"`) {
		t.Fatalf("alias failed: %d out=%q err=%q", code, out, errOut)
	}

	// Non-TTY remove without --yes fails safely.
	code, _, errOut = h.run("remove", "claude", "team2")
	if code == 0 || !strings.Contains(errOut, "--yes") {
		t.Fatalf("expected non-TTY remove refusal, got %d %q", code, errOut)
	}

	// Remove with --yes succeeds.
	code, out, errOut = h.run("rm", "claude", "team2", "--yes", "--json")
	if code != 0 || !strings.Contains(out, `"removed": true`) {
		t.Fatalf("rm --yes failed: %d out=%q err=%q", code, out, errOut)
	}

	// Run isolated session forwards child args and exit code.
	h.claude.runExitCode = 7
	code, _, _ = h.run("run", "--provider", "claude", "personal", "--", "-p", "hello")
	if code != 7 || len(h.claude.runArgs) != 2 || h.claude.runArgs[0] != "-p" || h.claude.runArgs[1] != "hello" {
		t.Fatalf("run failed: code=%d args=%v", code, h.claude.runArgs)
	}

	// Unsupported provider for run fails cleanly.
	code, _, errOut = h.run("run", "--provider", "agy", "main")
	if code != 2 || !strings.Contains(errOut, "does not support") {
		t.Fatalf("expected agy run error, got %d %q", code, errOut)
	}
}

func TestUsageAndRotateWithFamilyFilter(t *testing.T) {
	h := newHarness(t)

	// Refresh populates cache and renders normalized remaining %.
	code, out, errOut := h.run("usage", "--refresh", "--json")
	if code != 0 || !strings.Contains(out, `"remaining_pct": 88`) {
		t.Fatalf("usage --refresh failed: %d out=%q err=%q", code, out, errOut)
	}
	assertNoCanaries(t, "usage --refresh", out, errOut)

	// Text usage output.
	code, out, _ = h.run("usage")
	if code != 0 || !strings.Contains(out, "HEADROOM") || !strings.Contains(out, "88%") {
		t.Fatalf("usage text failed: %d out=%q", code, out)
	}

	// Rotate claude: active cl_work has 8% <= 10% threshold, switches to cl_personal (88%).
	code, out, errOut = h.run("rotate", "--provider", "claude", "--json")
	if code != 0 || !strings.Contains(out, `"switched": true`) || h.claude.live.MatchedID != "cl_personal" {
		t.Fatalf("rotate claude failed: %d out=%q err=%q active=%s", code, out, errOut, h.claude.live.MatchedID)
	}

	// Rotate agy --family 3p: ag_main has 70% 3p remaining (> threshold 10%), so no rotation.
	code, out, _ = h.run("rotate", "--provider", "agy", "--family", "3p", "--json")
	if code != 0 || !strings.Contains(out, `"switched": false`) {
		t.Fatalf("expected no rotation for agy 3p: %d out=%q", code, out)
	}

	// Rotate agy --family gemini --dry-run: ag_main has 5% gemini remaining <= 10%, selects ag_alt (90%).
	code, out, _ = h.run("rotate", "--provider", "agy", "--family", "gemini", "--dry-run", "--json")
	if code != 0 || !strings.Contains(out, `"target_id": "ag_alt"`) {
		t.Fatalf("expected ag_alt rotation for gemini: %d out=%q", code, out)
	}
}

func TestSecretCanaryRedactionAcrossErrorsAndDoctor(t *testing.T) {
	h := newHarness(t)

	// Inject canary tokens into provider error messages and doctor checks.
	h.claude.quotaErr["cl_work"] = fmt.Errorf("upstream 401 failed with %s and %s", canaryClaudeToken, canaryBearerSecret)
	h.agy.doctorChecks = []provider.DoctorCheck{
		{
			Name:        "agy.leaked",
			Status:      "warn",
			Detail:      "token error " + canaryGoogleToken + " refresh=" + canaryGoogleRefr,
			Remediation: "reauth without " + canaryGoogleToken,
		},
	}
	h.claude.switchErr = fmt.Errorf("switch failed token=%s", canaryClaudeToken)

	// Doctor text & JSON must scrub all canaries.
	code, out, errOut := h.run("doctor")
	if code != 0 || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("doctor failed: code=%d out=%q err=%q", code, out, errOut)
	}
	assertNoCanaries(t, "doctor text", out, errOut)

	code, out, errOut = h.run("doctor", "--json")
	if code != 0 || !strings.Contains(out, "[REDACTED]") {
		t.Fatalf("doctor --json failed: code=%d out=%q err=%q", code, out, errOut)
	}
	assertNoCanaries(t, "doctor json", out, errOut)

	// Usage error must scrub canaries.
	code, out, errOut = h.run("usage", "--provider", "claude", "--refresh", "--json")
	if code != 0 {
		t.Fatalf("usage error handling failed: %d", code)
	}
	assertNoCanaries(t, "usage error", out, errOut)

	// Switch error must scrub canaries.
	code, out, errOut = h.run("use", "claude", "personal", "--json")
	if code != 1 {
		t.Fatalf("expected exit 1 on switchErr, got %d", code)
	}
	assertNoCanaries(t, "switch error", out, errOut)
}

func TestExportImportBackupRestoreRebuildInitConfigAndCompletion(t *testing.T) {
	h := newHarness(t)

	// Config --init and --path.
	code, out, _ := h.run("config", "--init", "--json")
	if code != 0 || !strings.Contains(out, `"created": true`) {
		t.Fatalf("config --init failed: %d out=%q", code, out)
	}
	code, out, _ = h.run("config", "--path")
	if code != 0 || strings.TrimSpace(out) != h.app.Paths.ConfigFile {
		t.Fatalf("config --path failed: %d out=%q", code, out)
	}

	// Init --dry-run.
	code, out, _ = h.run("init", "--dry-run", "--json")
	if code != 0 || !strings.Contains(out, `"dry_run": true`) {
		t.Fatalf("init --dry-run failed: %d out=%q", code, out)
	}

	// Export using passphrase file (never argv).
	passPath := filepath.Join(h.dir, "pass.txt")
	if err := os.WriteFile(passPath, []byte("strong-test-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	exportPath := filepath.Join(h.dir, "bundle.subhop")
	code, out, errOut := h.run("export", "-o", exportPath, "--passphrase-file", passPath, "--json")
	if code != 0 || !strings.Contains(out, `"subhop-export:v1"`) {
		t.Fatalf("export failed: %d out=%q err=%q", code, out, errOut)
	}

	// Import --purge --yes via env var.
	h.env["SUBHOP_EXPORT_PASSPHRASE"] = "strong-test-passphrase"
	code, out, errOut = h.run("import", exportPath, "--purge", "--yes", "--json")
	if code != 0 || !strings.Contains(out, `"imported": 4`) {
		t.Fatalf("import failed: %d out=%q err=%q", code, out, errOut)
	}
	delete(h.env, "SUBHOP_EXPORT_PASSPHRASE")

	// Backup create, list, restore --latest.
	code, out, errOut = h.run("backup", "create", "--provider", "claude", "--json")
	if code != 0 || !strings.Contains(out, `"backup"`) {
		t.Fatalf("backup create failed: %d out=%q err=%q", code, out, errOut)
	}
	code, out, _ = h.run("backup", "list", "--provider", "claude")
	if code != 0 || !strings.Contains(out, "active-claude-") {
		t.Fatalf("backup list failed: %d out=%q", code, out)
	}
	code, out, errOut = h.run("restore", "--provider", "claude", "--latest", "--yes", "--json")
	if code != 0 || !strings.Contains(out, `"restored": true`) {
		t.Fatalf("restore failed: %d out=%q err=%q", code, out, errOut)
	}

	// Pending journals for BOTH claude and agy -> doctor reports both -> rebuild --recover-journal clears both.
	if err := h.app.Vault.BeginJournal(store.JournalEntry{Provider: "claude", TargetID: "cl_personal", Phase: "mutating"}); err != nil {
		t.Fatal(err)
	}
	if err := h.app.Vault.BeginJournal(store.JournalEntry{Provider: "agy", TargetID: "ag_alt", Phase: "mutating"}); err != nil {
		t.Fatal(err)
	}
	code, out, _ = h.run("doctor", "--json")
	if code != 0 || !strings.Contains(out, "vault.journal.claude") || !strings.Contains(out, "vault.journal.agy") {
		t.Fatalf("doctor missed multi-provider journals: %d out=%q", code, out)
	}
	code, out, errOut = h.run("rebuild", "--recover-journal", "--json")
	if code != 0 || !h.claude.recoveredJournal || !h.agy.recoveredJournal || !strings.Contains(out, `"recovered_journal": true`) {
		t.Fatalf("rebuild --recover-journal failed: %d out=%q err=%q", code, out, errOut)
	}

	// Dynamic completions + bash/zsh/fish scripts.
	for _, sh := range []string{"bash", "zsh", "fish"} {
		code, out, errOut = h.run("completion", sh)
		if code != 0 || !strings.Contains(out, "__complete") {
			t.Fatalf("completion %s failed: %d out=%q err=%q", sh, code, out, errOut)
		}
	}
	code, out, _ = h.run("__complete", "accounts", "claude", "wo")
	if code != 0 || !strings.Contains(out, "work") {
		t.Fatalf("__complete accounts failed: %d out=%q", code, out)
	}
	code, out, _ = h.run("__complete", "providers")
	if code != 0 || !strings.Contains(out, "claude") || !strings.Contains(out, "agy") {
		t.Fatalf("__complete providers failed: %d out=%q", code, out)
	}
}

func buildTestTarGz(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(payload))}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestUpgradeVerifyAndHomebrewGuard(t *testing.T) {
	if !IsHomebrewManagedPath("/opt/homebrew/Cellar/subhop/0.1.0/bin/subhop") {
		t.Fatal("expected /opt/homebrew/ to be detected as Homebrew")
	}
	if IsHomebrewManagedPath("/home/user/.local/bin/subhop") {
		t.Fatal("did not expect ~/.local/bin to be detected as Homebrew")
	}

	h := newHarness(t)
	newBin := []byte("#!/bin/sh\necho subhop v0.2.0\n")
	assetName := fmt.Sprintf("subhop_v0.2.0_%s_%s.tar.gz", runtime.GOOS, runtime.GOARCH)
	archive := buildTestTarGz(t, "subhop", newBin)
	sum := sha256.Sum256(archive)
	checksums := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			_, _ = fmt.Fprint(w, `{"tag_name":"v0.2.0"}`)
		case "/releases/download/v0.2.0/checksums.txt":
			_, _ = w.Write([]byte(checksums))
		case "/releases/download/v0.2.0/" + assetName:
			_, _ = w.Write(archive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	binDir := filepath.Join(h.dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(binDir, "subhop")
	if err := os.WriteFile(exePath, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	h.app.ReleaseBaseURL = srv.URL
	h.app.HTTPClient = srv.Client()
	h.app.ExecutablePath = func() (string, error) { return exePath, nil }

	// --check text & JSON modes.
	code, out, errOut := h.run("upgrade", "--check")
	if code != 0 || !strings.Contains(out, "update available") {
		t.Fatalf("upgrade --check text failed: %d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = h.run("upgrade", "--check", "--json")
	if code != 0 || !strings.Contains(out, `"target_version": "v0.2.0"`) || !strings.Contains(out, `"updated": false`) {
		t.Fatalf("upgrade --check failed: %d out=%q err=%q", code, out, errOut)
	}

	// Real upgrade atomically swaps binary after SHA-256 verification.
	code, out, errOut = h.run("upgrade", "--json")
	if code != 0 || !strings.Contains(out, `"updated": true`) {
		t.Fatalf("upgrade failed: %d out=%q err=%q", code, out, errOut)
	}
	gotBin, err := os.ReadFile(exePath)
	if err != nil || !bytes.Equal(gotBin, newBin) {
		t.Fatalf("binary not updated cleanly: err=%v got=%q", err, gotBin)
	}

	// Already current returns exit 0 cleanly.
	h.app.Build.Version = "v0.2.0"
	code, out, _ = h.run("upgrade")
	if code != 0 || !strings.Contains(out, "already up to date") {
		t.Fatalf("already up to date failed: %d out=%q", code, out)
	}

	// Verify confirms local binary matches v0.2.0 release byte-for-byte (text & json).
	code, out, errOut = h.run("verify")
	if code != 0 || !strings.Contains(out, "Verified subhop v0.2.0") {
		t.Fatalf("verify text failed: %d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = h.run("verify", "--json")
	if code != 0 || !strings.Contains(out, `"verified": true`) {
		t.Fatalf("verify failed: %d out=%q err=%q", code, out, errOut)
	}

	// Verify detects tampered binary.
	if err := os.WriteFile(exePath, []byte("tampered"), 0o755); err != nil {
		t.Fatal(err)
	}
	code, _, errOut = h.run("verify")
	if code != 1 || !strings.Contains(errOut, "SHA-256 mismatch") {
		t.Fatalf("expected verify mismatch exit 1, got %d err=%q", code, errOut)
	}

	// Homebrew Cellar guard blocks self-update cleanly (text & json).
	h.app.ExecutablePath = func() (string, error) { return "/opt/homebrew/Cellar/subhop/0.1.0/bin/subhop", nil }
	h.app.Build.Version = "v0.1.0"
	code, out, _ = h.run("upgrade")
	if code != 1 || !strings.Contains(out, "brew upgrade subhop") {
		t.Fatalf("expected Homebrew guard text exit 1, got %d out=%q", code, out)
	}
	code, out, _ = h.run("upgrade", "--json")
	if code != 1 || !strings.Contains(out, `"managed_by": "homebrew"`) {
		t.Fatalf("expected Homebrew guard exit 1, got %d out=%q", code, out)
	}
}

func TestEdgeCasesPickerPassphraseResolutionAndTextOutputs(t *testing.T) {
	h := newHarness(t)

	// Render helpers: quota bars & countdown windows.
	pal := makePalette(true)
	if !strings.Contains(RenderQuotaBar(12, pal), pal.red) {
		t.Fatal("expected red bar for <20%")
	}
	if !strings.Contains(RenderQuotaBar(35, pal), pal.amber) {
		t.Fatal("expected amber bar for 20-49%")
	}
	if !strings.Contains(RenderQuotaBar(150, makePalette(false)), "100%") {
		t.Fatal("expected clamped 100%")
	}
	now := h.now
	past := now.Add(-time.Minute)
	sec := now.Add(30 * time.Second)
	mins := now.Add(42 * time.Minute)
	hrs := now.Add(3 * time.Hour)
	days := now.Add(72 * time.Hour)
	if FormatCountdown(nil, now) != "-" || FormatCountdown(&past, now) != "soon" ||
		FormatCountdown(&sec, now) != "<1m" || FormatCountdown(&mins, now) != "42m" ||
		FormatCountdown(&hrs, now) != "3h" || FormatCountdown(&days, now) != "3d" {
		t.Fatal("FormatCountdown edge case mismatch")
	}

	// Account resolution: email, number, prefix, ambiguity, and "-" error.
	reg, err := h.app.Vault.LoadRegistry()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := h.app.resolveAccount(reg, "claude", "personal@example.com")
	if err != nil || rec.ID != "cl_personal" {
		t.Fatalf("resolve by email failed: %v %+v", err, rec)
	}
	rec, err = h.app.resolveAccount(reg, "claude", "2")
	if err != nil || rec.ID != "cl_personal" {
		t.Fatalf("resolve by number failed: %v %+v", err, rec)
	}
	rec, err = h.app.resolveAccount(reg, "claude", "pers")
	if err != nil || rec.ID != "cl_personal" {
		t.Fatalf("resolve by prefix failed: %v %+v", err, rec)
	}
	if _, err := h.app.resolveAccount(reg, "", "-"); err == nil {
		t.Fatal("expected '-' with multiple providers to error")
	}

	// Picker cancel & invalid input.
	slots, _, _ := h.app.buildSlots(context.Background(), reg, h.app.Registry.All(), false)
	if _, err := PickAccount(strings.NewReader("q\n"), &bytes.Buffer{}, "Pick", slots, false, now); err == nil {
		t.Fatal("expected cancel error")
	}
	if _, err := PickAccount(strings.NewReader("99\n"), &bytes.Buffer{}, "Pick", slots, false, now); err == nil {
		t.Fatal("expected out-of-range error")
	}

	// Interactive Confirm on TTY.
	ok, err := Confirm(strings.NewReader("y\n"), &bytes.Buffer{}, "Proceed?", false, true)
	if err != nil || !ok {
		t.Fatalf("expected TTY confirm yes, got %v %v", ok, err)
	}
	ok, err = Confirm(strings.NewReader("n\n"), &bytes.Buffer{}, "Proceed?", false, true)
	if err != nil || ok {
		t.Fatalf("expected TTY confirm no, got %v %v", ok, err)
	}

	// ReadPassphrase via stdin works without TTY echo toggle.
	p, err := ReadPassphrase(strings.NewReader("stdin-secret\n"), &bytes.Buffer{}, "", true, nil, false, false)
	if err != nil || string(p) != "stdin-secret" {
		t.Fatalf("stdin passphrase failed: %v %q", err, p)
	}

	// ReadPassphrase fails closed if interactive TTY echo cannot be disabled (non-terminal reader or pipe).
	if _, err := ReadPassphrase(strings.NewReader("echoed-secret\n"), &bytes.Buffer{}, "", false, nil, true, false); !errors.Is(err, ErrEchoDisableUnsupported) {
		t.Fatalf("expected ErrEchoDisableUnsupported for non-TTY reader, got %v", err)
	}
	pipeR, pipeW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_ = pipeW.Close()
	if _, err := ReadPassphrase(pipeR, &bytes.Buffer{}, "", false, nil, true, false); !errors.Is(err, ErrEchoDisableUnsupported) {
		_ = pipeR.Close()
		t.Fatalf("expected ErrEchoDisableUnsupported for pipe fd, got %v", err)
	}
	_ = pipeR.Close()

	// Interactive TTY passphrase disables echo and ALWAYS restores echo on both success and mismatch.
	restoredCount := 0
	origDisable := disableTTYEcho
	disableTTYEcho = func(_ io.Reader) (func(), error) {
		return func() { restoredCount++ }, nil
	}
	t.Cleanup(func() { disableTTYEcho = origDisable })

	p, err = ReadPassphrase(strings.NewReader("tty-pass\ntty-pass\n"), &bytes.Buffer{}, "", false, nil, true, true)
	if err != nil || string(p) != "tty-pass" || restoredCount != 1 {
		t.Fatalf("tty passphrase failed: err=%v pass=%q restored=%d", err, p, restoredCount)
	}
	if _, err := ReadPassphrase(strings.NewReader("a\nb\n"), &bytes.Buffer{}, "", false, nil, true, true); err == nil || restoredCount != 2 {
		t.Fatalf("expected mismatched TTY passphrases to fail and restore echo: err=%v restored=%d", err, restoredCount)
	}
	disableTTYEcho = origDisable

	// Global flags, text outputs for version --verbose, config, init (real adopt), doctor refresh-intent + fail check.
	code, out, _ := h.run("--color", "version", "--verbose")
	if code != 0 || !strings.Contains(out, "commit: abcdef123456") {
		t.Fatalf("version --verbose text failed: %d out=%q", code, out)
	}
	code, out, _ = h.run("config")
	if code != 0 || !strings.Contains(out, "Encrypt vault:") {
		t.Fatalf("config text failed: %d out=%q", code, out)
	}

	// Unmanaged live session -> init adopts it cleanly.
	h.claude.live = provider.LiveIdentity{Found: true, Source: "file", MatchedID: "", Email: "adopted@example.com"}
	code, out, errOut := h.run("init")
	if code != 0 || !strings.Contains(out, "adopted") {
		t.Fatalf("init adopt failed: %d out=%q err=%q", code, out, errOut)
	}

	// Refresh intent warning + provider fail -> doctor returns exit 1.
	if err := h.app.Vault.WriteRefreshIntent(store.RefreshIntent{Provider: "claude", AccountID: "cl_work", BeforeFingerprint: "fp"}); err != nil {
		t.Fatal(err)
	}
	h.claude.doctorChecks = []provider.DoctorCheck{
		{Name: "claude.broken", Status: "fail", Detail: "missing creds", Remediation: "subhop login --provider claude"},
	}
	code, out, _ = h.run("doctor")
	if code != 1 || !strings.Contains(out, "refresh_intent") || !strings.Contains(out, "fix: subhop login") {
		t.Fatalf("doctor fail/intent check failed: %d out=%q", code, out)
	}

	// Text outputs for rotate dry-run, add, login, alias, rebuild, backup create/restore, export/import.
	h.claude.doctorChecks = nil
	code, out, _ = h.run("rotate", "--provider", "agy", "--family", "gemini", "--refresh", "--dry-run")
	if code != 0 || !strings.Contains(out, "[dry-run]") {
		t.Fatalf("rotate text dry-run failed: %d out=%q", code, out)
	}
	code, out, _ = h.run("rebuild")
	if code != 0 || !strings.Contains(out, "Rebuilt registry") {
		t.Fatalf("rebuild text failed: %d out=%q", code, out)
	}
	code, out, _ = h.run("backup", "create", "--provider", "agy")
	if code != 0 || !strings.Contains(out, "Created backup:") {
		t.Fatalf("backup create text failed: %d out=%q", code, out)
	}
	code, out, _ = h.run("backup", "restore", "--provider", "agy", "--latest", "-y")
	if code != 0 || !strings.Contains(out, "Restored agy account") {
		t.Fatalf("backup restore text failed: %d out=%q", code, out)
	}
	code, out, _ = h.run("alias", "claude", "cl_work", "work2")
	if code != 0 || !strings.Contains(out, "Updated alias") {
		t.Fatalf("alias text failed: %d out=%q", code, out)
	}
	code, _, errOut = h.run("alias", "claude", "cl_work", "-")
	if code != 2 || !strings.Contains(errOut, "reserved") {
		t.Fatalf("expected '-' alias rejection, got %d %q", code, errOut)
	}
	code, _, _ = h.run("completion", "invalid-shell")
	if code != 2 {
		t.Fatalf("expected exit 2 for invalid shell, got %d", code)
	}
}

func TestFormatQuotaReasonRenderQuotaLinesAndAutoFetch(t *testing.T) {
	h := newHarness(t)
	now := h.now
	retryIn2m := now.Add(2 * time.Minute)
	fetched12mAgo := now.Add(-12 * time.Minute)

	cases := []struct {
		name string
		q    *provider.QuotaSnapshot
		want string
	}{
		{"nil", nil, "not fetched yet"},
		{"rate_limit_retry", &provider.QuotaSnapshot{Error: "usage API rate limited (HTTP 429)", BackoffUntil: &retryIn2m}, "rate-limited (retry 2m)"},
		{"offline", &provider.QuotaSnapshot{Error: "dial tcp: no such host"}, "offline"},
		{"reauth", &provider.QuotaSnapshot{Error: "usage API returned HTTP 401"}, "re-auth needed"},
		{"setup_token", &provider.QuotaSnapshot{Error: "setup-token (user:inference only)"}, "setup-token (no usage scope)"},
		{"timeout", &provider.QuotaSnapshot{Error: "context deadline exceeded"}, "timed out"},
		{"stale_cached", &provider.QuotaSnapshot{
			Stale:     true,
			FetchedAt: fetched12mAgo,
			Buckets:   []provider.Bucket{{ID: "5h", Group: "Claude", Window: "5h", RemainingPct: 60}},
		}, "cached 12m ago"},
	}
	for _, tc := range cases {
		got := FormatQuotaReason(tc.q, now)
		if !strings.Contains(got, tc.want) {
			t.Fatalf("FormatQuotaReason(%s): got %q want substring %q", tc.name, got, tc.want)
		}
		if strings.Contains(got, "[quota unavailable]") {
			t.Fatalf("FormatQuotaReason(%s) must never return legacy placeholder: %q", tc.name, got)
		}
	}

	// RenderQuotaLines for agy displays both Gemini and Claude/GPT rows with 5h + 7d bars and reset countdowns.
	r5 := now.Add(2*time.Hour + 41*time.Minute)
	r7 := now.Add(5*24*time.Hour + 5*time.Hour)
	agyLines := RenderQuotaLines("agy", &provider.QuotaSnapshot{
		Provider: "agy",
		Buckets: []provider.Bucket{
			{ID: "gemini-5h", Group: "Gemini Models", Window: "5h", RemainingPct: 50, ResetsAt: &r5},
			{ID: "gemini-weekly", Group: "Gemini Models", Window: "weekly", RemainingPct: 5, ResetsAt: &r7},
			{ID: "3p-5h", Group: "Claude and GPT models", Window: "5h", RemainingPct: 0, ResetsAt: &r5},
			{ID: "3p-weekly", Group: "Claude and GPT models", Window: "weekly", RemainingPct: 49, ResetsAt: &r7},
		},
	}, makePalette(false), now, "  ")
	joinedAgy := strings.Join(agyLines, "\n")
	for _, want := range []string{"Gemini", "Claude/GPT", "5h", "7d", "resets in 2h 41m (", "resets in 5d 5h (", "█", "░"} {
		if !strings.Contains(joinedAgy, want) {
			t.Fatalf("agy RenderQuotaLines missing %q:\n%s", want, joinedAgy)
		}
	}
	// Verify FormatResetDisplay includes exact local date/time and timezone abbreviation.
	resetStr := FormatResetDisplay(&r5, now)
	wantLocal := r5.In(time.Local).Format("Jan 2 15:04 MST")
	if !strings.Contains(resetStr, "resets in 2h 41m") || !strings.Contains(resetStr, wantLocal) {
		t.Fatalf("FormatResetDisplay mismatch: got %q want relative + %q", resetStr, wantLocal)
	}

	// Auto-fetch on status & list populates live quota bars without manual --refresh, while --no-usage skips bars.
	code, out, errOut := h.run("status")
	if code != 0 || !strings.Contains(out, "█") || !strings.Contains(out, "resets") {
		t.Fatalf("status auto-fetch failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, _ = h.run("status", "--no-usage")
	if code != 0 || strings.Contains(out, "█") {
		t.Fatalf("status --no-usage should skip quota bars: code=%d out=%q", code, out)
	}
	code, out, errOut = h.run("list")
	if code != 0 || !strings.Contains(out, "Gemini") || !strings.Contains(out, "Claude/GPT") || strings.Contains(out, "[quota unavailable]") {
		t.Fatalf("list auto-fetch failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// Bare `subhop` on TTY launches interactive picker; pressing q exits cleanly with 0.
	h.isTTY = true
	h.app.Stdin = strings.NewReader("q\n")
	code, out, errOut = h.run()
	if code != 0 || !strings.Contains(out, "Switch account") {
		t.Fatalf("bare subhop TTY cancel failed: code=%d out=%q err=%q", code, out, errOut)
	}
	// Bare `subhop` on non-TTY prints help cleanly.
	h.isTTY = false
	code, out, _ = h.run()
	if code != 0 || !strings.Contains(out, "Usage:") {
		t.Fatalf("bare subhop non-TTY help failed: code=%d out=%q", code, out)
	}

	// ANSI-aware visibleWidth & physicalRows calculation.
	coloredLine := makePalette(true).green + "hello world" + makePalette(true).reset
	if got := visibleWidth(coloredLine); got != 11 {
		t.Fatalf("visibleWidth mismatch: got %d want 11", got)
	}
	if rows := physicalRows([]string{strings.Repeat("x", 85), "short"}, 80); rows != 3 {
		t.Fatalf("physicalRows mismatch: got %d want 3", rows)
	}
}

type managedFakeProvider struct {
	*fakeProvider
	runOpts provider.RunOptions
	runAcct store.AccountRecord
}

var _ provider.ManagedRunner = (*managedFakeProvider)(nil)

func (m *managedFakeProvider) Run(_ context.Context, acct store.AccountRecord, opts provider.RunOptions) (int, error) {
	m.runAcct = acct
	m.runOpts = opts
	return m.runExitCode, nil
}

func TestRunAgyManagedRunnerLoginActivateAndHonestSwitchMessages(t *testing.T) {
	h := newHarness(t)
	h.agy.supportsRun = true
	managedAgy := &managedFakeProvider{fakeProvider: h.agy}
	h.app.Registry = provider.NewRegistry(h.claude, managedAgy)

	// 1. Omitting account on `subhop run agy -- ...` resolves active account and enables FollowActive.
	managedAgy.runExitCode = 0
	code, _, errOut := h.run("run", "agy", "--", "usage", "--json")
	if code != 0 {
		t.Fatalf("run agy omitted account failed: code=%d err=%q", code, errOut)
	}
	if managedAgy.runAcct.ID != "ag_main" || !managedAgy.runOpts.FollowActive || managedAgy.runOpts.CrossAccountResume {
		t.Fatalf("unexpected managed agy run state: acct=%s opts=%+v", managedAgy.runAcct.ID, managedAgy.runOpts)
	}
	if len(managedAgy.runOpts.Args) != 2 || managedAgy.runOpts.Args[0] != "usage" {
		t.Fatalf("unexpected forwarded args: %v", managedAgy.runOpts.Args)
	}

	// 2. Explicit account + --follow-active + --cross-account-resume + --resume.
	managedAgy.runExitCode = 3
	code, _, errOut = h.run("run", "agy", "alt", "--follow-active", "--cross-account-resume", "--resume", "conv-42", "--", "--flag")
	if code != 3 {
		t.Fatalf("expected child exit 3, got %d err=%q", code, errOut)
	}
	if managedAgy.runAcct.ID != "ag_alt" || !managedAgy.runOpts.FollowActive || !managedAgy.runOpts.CrossAccountResume || managedAgy.runOpts.ResumeID != "conv-42" {
		t.Fatalf("unexpected explicit managed agy opts: acct=%s opts=%+v", managedAgy.runAcct.ID, managedAgy.runOpts)
	}

	// 3. Honest switch adoption messages on claude and agy.
	code, out, errOut := h.run("use", "claude", "personal")
	if code != 0 || !strings.Contains(out, "credentials committed (running claude sessions adopt automatically on next check)") {
		t.Fatalf("missing honest claude switch note: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = h.run("use", "agy", "alt")
	if code != 0 || !strings.Contains(out, "active account updated for new agy launches") || !strings.Contains(out, "subhop reload") || !strings.Contains(out, "subhop run agy") {
		t.Fatalf("missing honest agy switch note: code=%d out=%q err=%q", code, out, errOut)
	}

	// 4. `subhop login --activate` routes through Switch and emits honest switch note + JSON result.
	code, out, errOut = h.run("login", "--provider", "claude", "--alias", "fresh", "--activate")
	if code != 0 || h.claude.live.MatchedID != "cl_new" || !strings.Contains(out, "credentials committed (running claude sessions adopt automatically on next check)") {
		t.Fatalf("login --activate failed: code=%d active=%s out=%q err=%q", code, h.claude.live.MatchedID, out, errOut)
	}
	code, out, errOut = h.run("login", "--provider", "agy", "--alias", "fresh-agy", "--activate", "--json")
	if code != 0 || managedAgy.live.MatchedID != "ag_gcp" || !strings.Contains(out, `"activated": true`) {
		t.Fatalf("login --activate --json failed: code=%d active=%s out=%q err=%q", code, managedAgy.live.MatchedID, out, errOut)
	}
}

func TestWhoamiCommandAndAliases(t *testing.T) {
	h := newHarness(t)

	// 1. Default text output (zero network calls) shows both providers cleanly.
	code, out, errOut := h.run("whoami")
	if code != 0 {
		t.Fatalf("whoami failed: code=%d err=%q", code, errOut)
	}
	if !strings.Contains(out, "claude") || !strings.Contains(out, "work@example.com") || !strings.Contains(out, "[max]") {
		t.Fatalf("whoami missing claude row: %q", out)
	}
	if !strings.Contains(out, "agy") || !strings.Contains(out, "main@example.com") || !strings.Contains(out, "[consumer]") {
		t.Fatalf("whoami missing agy row: %q", out)
	}

	// 2. Aliases `current` and `active` with --provider and --json.
	code, out, errOut = h.run("current", "--provider", "agy", "--json")
	if code != 0 || !strings.Contains(out, `"email": "main@example.com"`) || strings.Contains(out, `"claude"`) {
		t.Fatalf("current --provider agy --json failed: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = h.run("active", "--provider", "claude", "--quota")
	if code != 0 || !strings.Contains(out, "work@example.com") || !strings.Contains(out, "%") {
		t.Fatalf("active --provider claude --quota failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// 3. Drift detection & signed-out state reflect LIVE truth (not stale registry).
	h.agy.live = provider.LiveIdentity{Found: false}
	code, out, errOut = h.run("whoami", "--provider", "agy")
	if code != 0 || !strings.Contains(out, "(not logged in)") || !strings.Contains(out, "(drifted from vault:") {
		t.Fatalf("expected signed-out + drift warning, got code=%d out=%q err=%q", code, out, errOut)
	}
}
