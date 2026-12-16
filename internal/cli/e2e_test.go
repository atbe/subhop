package cli_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	e2eCanaryClaudeA = "sk-ant-oat01-E2E_CANARY_CLAUDE_A_11111"
	e2eCanaryClaudeB = "sk-ant-oat01-E2E_CANARY_CLAUDE_B_22222"
	e2eCanaryAgyAcc  = "ya29.E2E_CANARY_AGY_ACCESS_33333"
	e2eCanaryAgyRef  = "1//E2E_CANARY_AGY_REFRESH_44444"
)

func buildRealBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "subhop")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	cmd := exec.Command("go", "build", "-trimpath", "-o", bin, "../..")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build subhop binary: %v\n%s", err, string(out))
	}
	return bin
}

func makeFakeJWT(sub, email string) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	body, _ := json.Marshal(map[string]string{"sub": sub, "email": email})
	return hdr + "." + base64.RawURLEncoding.EncodeToString(body) + ".sig"
}

func runBin(t *testing.T, bin string, env []string, args ...string) (int, string, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			code = exitErr.ExitCode()
		} else {
			t.Fatalf("exec %v: %v", args, err)
		}
	}
	combined := stdout.String() + "\n" + stderr.String()
	for _, secret := range []string{e2eCanaryClaudeA, e2eCanaryClaudeB, e2eCanaryAgyAcc, e2eCanaryAgyRef} {
		if strings.Contains(combined, secret) {
			t.Fatalf("E2E command %v leaked secret canary %q:\n%s", args, secret, combined)
		}
	}
	return code, stdout.String(), stderr.String()
}

func writeClaudeLive(t *testing.T, home, email, acctUUID, orgUUID, accessTok, refreshTok string) {
	t.Helper()
	claudeDir := filepath.Join(home, ".claude")
	if err := os.MkdirAll(claudeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	creds := map[string]any{
		"claudeAiOauth": map[string]any{
			"accessToken":      accessTok,
			"refreshToken":     refreshTok,
			"expiresAt":        time.Now().Add(2 * time.Hour).UnixMilli(),
			"subscriptionType": "max",
			"accountUuid":      acctUUID,
			"organizationUuid": orgUUID,
		},
		"mcpOAuth": map[string]any{
			"linear": map[string]any{"token": "keep-mcp-token"},
		},
	}
	rawCreds, _ := json.MarshalIndent(creds, "", "  ")
	if err := os.WriteFile(filepath.Join(claudeDir, ".credentials.json"), rawCreds, 0o600); err != nil {
		t.Fatal(err)
	}

	globalCfg := map[string]any{
		"oauthAccount": map[string]any{
			"accountUuid":      acctUUID,
			"emailAddress":     email,
			"organizationUuid": orgUUID,
			"organizationName": "Example Org",
			"billingType":      "claude_max",
		},
		"projects":    map[string]any{"/repo/demo": map[string]any{"trusted": true}},
		"mcpServers":  map[string]any{"demo": map[string]any{"command": "echo"}},
		"tipsHistory": map[string]any{"tip1": 1},
	}
	rawCfg, _ := json.MarshalIndent(globalCfg, "", "  ")
	if err := os.WriteFile(filepath.Join(home, ".claude.json"), rawCfg, 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeAgyLive(t *testing.T, home, sub, email, authMethod, projectID, region, accessTok, refreshTok string) {
	t.Helper()
	agyDir := filepath.Join(home, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(agyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tf := map[string]any{
		"token": map[string]any{
			"access_token":  accessTok,
			"refresh_token": refreshTok,
			"token_type":    "Bearer",
			"expiry":        time.Now().Add(2 * time.Hour).UTC().Format(time.RFC3339Nano),
		},
		"auth_method":    authMethod,
		"id_token":       makeFakeJWT(sub, email),
		"id_token_email": email,
	}
	if projectID != "" {
		tf["project_id"] = projectID
	}
	if region != "" {
		tf["region"] = region
	}
	raw, _ := json.MarshalIndent(tf, "", "  ")
	if err := os.WriteFile(filepath.Join(agyDir, "antigravity-oauth-token"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBinaryE2EClaudeAgyAndConcurrency(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake CLI scripts require unix")
	}

	bin := buildRealBinary(t)
	root := t.TempDir()
	home := filepath.Join(root, "home")
	dataDir := filepath.Join(root, "subhop")
	fakeBinDir := filepath.Join(root, "fakebin")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(fakeBinDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Fake `claude` binary for `run` and `auth status`.
	fakeClaude := filepath.Join(fakeBinDir, "claude")
	claudeScript := `#!/bin/sh
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  echo '{"loggedIn":true,"authMethod":"claude.ai"}'
  exit 0
fi
if [ "$1" = "--check-isolated" ]; then
  echo "ISOLATED_DIR=${CLAUDE_CONFIG_DIR}"
  exit 0
fi
echo "claude ok: $*"
exit 0
`
	if err := os.WriteFile(fakeClaude, []byte(claudeScript), 0o755); err != nil {
		t.Fatal(err)
	}

	// Fake `agy` binary emitting realistic `agy usage --json`.
	fakeAgy := filepath.Join(fakeBinDir, "agy")
	resetISO := time.Now().Add(3 * time.Hour).UTC().Format(time.RFC3339)
	agyScript := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "usage" ] && [ "$2" = "--json" ]; then
  cat <<'JSON'
{
  "status": "ok",
  "command": {
    "name": "usage",
    "data": {
      "groups": [
        {
          "name": "Gemini Models",
          "buckets": [
            {"id": "gemini-5h", "name": "Gemini 5h", "window": "5h", "remaining_fraction": 0.08, "reset_time": "%s"}
          ]
        },
        {
          "name": "Claude and GPT models",
          "buckets": [
            {"id": "3p-5h", "name": "3P 5h", "window": "5h", "remaining_fraction": 0.85, "reset_time": "%s"}
          ]
        }
      ]
    }
  }
}
JSON
  exit 0
fi
echo "agy 1.5.26"
exit 0
`, resetISO, resetISO)
	if err := os.WriteFile(fakeAgy, []byte(agyScript), 0o755); err != nil {
		t.Fatal(err)
	}

	env := []string{
		"HOME=" + home,
		"SUBHOP_HOME=" + dataDir,
		"SUBHOP_AGY_STORAGE=file",
		"SUBHOP_NO_UPDATE_CHECK=1",
		"NO_COLOR=1",
		"PATH=" + fakeBinDir + ":" + os.Getenv("PATH"),
	}

	// Seed generic gemini-cli file that MUST NEVER be modified.
	genericGemini := filepath.Join(home, ".gemini", "oauth_creds.json")
	if err := os.MkdirAll(filepath.Dir(genericGemini), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(genericGemini, []byte("generic-gemini-untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	agySettings := filepath.Join(home, ".gemini", "antigravity-cli", "settings.json")
	if err := os.MkdirAll(filepath.Dir(agySettings), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agySettings, []byte(`{"trustedWorkspaces":["/workspace/keep"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	origInstallID := "11111111-2222-4333-8444-555555555555"
	agyInstallID := filepath.Join(home, ".gemini", "antigravity-cli", "installation_id")
	if err := os.WriteFile(agyInstallID, []byte(origInstallID), 0o600); err != nil {
		t.Fatal(err)
	}

	// Seed live Claude account A + live Agy consumer account A.
	writeClaudeLive(t, home, "work@example.com", "uuid-claude-a", "org-a", e2eCanaryClaudeA, "sk-ant-ort01-E2E_REF_A")
	writeAgyLive(t, home, "sub-agy-1", "alice@example.com", "consumer", "", "", e2eCanaryAgyAcc, e2eCanaryAgyRef)

	// 1. `subhop init --json` adopts both live accounts.
	code, out, errOut := runBin(t, bin, env, "init", "--json")
	if code != 0 || !strings.Contains(out, `"adopted"`) {
		t.Fatalf("init failed: code=%d out=%s err=%s", code, out, errOut)
	}

	// Alias the adopted accounts.
	code, _, errOut = runBin(t, bin, env, "alias", "claude", "work@example.com", "work")
	if code != 0 {
		t.Fatalf("alias claude work failed: %d %s", code, errOut)
	}
	code, _, errOut = runBin(t, bin, env, "alias", "agy", "alice@example.com", "consumer")
	if code != 0 {
		t.Fatalf("alias agy consumer failed: %d %s", code, errOut)
	}

	// 2. Adopt Claude account B and Agy GCP PayGo account B.
	writeClaudeLive(t, home, "personal@example.com", "uuid-claude-b", "org-b", e2eCanaryClaudeB, "sk-ant-ort01-E2E_REF_B")
	code, out, errOut = runBin(t, bin, env, "add", "--provider", "claude", "--alias", "personal", "--json")
	if code != 0 || !strings.Contains(out, `"personal"`) {
		t.Fatalf("add claude personal failed: %d out=%s err=%s", code, out, errOut)
	}

	writeAgyLive(t, home, "sub-agy-1", "alice@example.com", "gcp", "paygo-proj-1", "us", "ya29.E2E_GCP_ACCESS_55555", "1//E2E_GCP_REFRESH_66666")
	code, out, errOut = runBin(t, bin, env, "add", "--provider", "agy", "--alias", "paygo", "--json")
	if code != 0 || !strings.Contains(out, `"paygo"`) {
		t.Fatalf("add agy paygo failed: %d out=%s err=%s", code, out, errOut)
	}

	// 3. Status & list in text and JSON.
	code, out, errOut = runBin(t, bin, env, "status")
	if code != 0 || !strings.Contains(out, "CLAUDE") || !strings.Contains(out, "AGY") {
		t.Fatalf("status failed: %d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runBin(t, bin, env, "list", "--json")
	if code != 0 || !strings.Contains(out, "personal@example.com") || !strings.Contains(out, "paygo") {
		t.Fatalf("list --json failed: %d out=%s err=%s", code, out, errOut)
	}

	// 4. Switch Claude B -> A, verify mcpOAuth + .claude.json extra keys preserved, then `use -` and idempotent no-op.
	code, out, errOut = runBin(t, bin, env, "use", "claude", "work")
	if code != 0 || !strings.Contains(out, "Switched claude") {
		t.Fatalf("use claude work failed: %d out=%s err=%s", code, out, errOut)
	}
	credsRaw, _ := os.ReadFile(filepath.Join(home, ".claude", ".credentials.json"))
	if !strings.Contains(string(credsRaw), "keep-mcp-token") || !strings.Contains(string(credsRaw), e2eCanaryClaudeA) {
		t.Fatalf("claude creds did not switch cleanly or lost mcpOAuth: %s", string(credsRaw))
	}
	cfgRaw, _ := os.ReadFile(filepath.Join(home, ".claude.json"))
	if !strings.Contains(string(cfgRaw), "/repo/demo") || !strings.Contains(string(cfgRaw), "work@example.com") || !strings.Contains(string(cfgRaw), "tipsHistory") {
		t.Fatalf(".claude.json lost non-auth keys or wrong email: %s", string(cfgRaw))
	}

	// Idempotent no-op returns exit 0.
	code, out, _ = runBin(t, bin, env, "use", "claude", "work")
	if code != 0 || !strings.Contains(out, "already active") {
		t.Fatalf("expected idempotent no-op exit 0: %d %s", code, out)
	}

	// `use claude -` toggles back to personal.
	code, out, errOut = runBin(t, bin, env, "use", "claude", "-")
	if code != 0 || !strings.Contains(out, "Switched claude") {
		t.Fatalf("use claude - failed: %d out=%s err=%s", code, out, errOut)
	}

	// 5. `subhop run` isolated Claude session.
	code, out, errOut = runBin(t, bin, env, "run", "--provider", "claude", "work", "--", "--check-isolated")
	if code != 0 || !strings.Contains(out, "ISOLATED_DIR="+filepath.Join(dataDir, "sessions", "claude")) {
		t.Fatalf("subhop run failed: %d out=%s err=%s", code, out, errOut)
	}

	// 6. Switch Agy paygo -> consumer -> paygo: verify settings.json `gcp` sync + trustedWorkspaces + installation_id swap!
	code, _, errOut = runBin(t, bin, env, "use", "agy", "consumer")
	if code != 0 {
		t.Fatalf("use agy consumer failed: %d %s", code, errOut)
	}
	setBytes, _ := os.ReadFile(agySettings)
	if !strings.Contains(string(setBytes), "/workspace/keep") || strings.Contains(string(setBytes), "paygo-proj-1") {
		t.Fatalf("consumer settings.json mismatch: %s", string(setBytes))
	}
	iidConsumer, _ := os.ReadFile(agyInstallID)
	if strings.TrimSpace(string(iidConsumer)) != origInstallID {
		t.Fatalf("expected original installation_id for consumer, got %q", string(iidConsumer))
	}

	code, _, errOut = runBin(t, bin, env, "use", "agy", "paygo")
	if code != 0 {
		t.Fatalf("use agy paygo failed: %d %s", code, errOut)
	}
	setBytes, _ = os.ReadFile(agySettings)
	if !strings.Contains(string(setBytes), "/workspace/keep") || !strings.Contains(string(setBytes), "paygo-proj-1") {
		t.Fatalf("paygo settings.json mismatch: %s", string(setBytes))
	}
	iidPaygo, _ := os.ReadFile(agyInstallID)
	if strings.TrimSpace(string(iidPaygo)) == "" || strings.TrimSpace(string(iidPaygo)) == origInstallID {
		t.Fatalf("expected distinct installation_id for paygo, got %q", string(iidPaygo))
	}
	// Verify generic gemini-cli file is untouched.
	if got, _ := os.ReadFile(genericGemini); string(got) != "generic-gemini-untouched" {
		t.Fatalf("generic gemini-cli file was modified: %q", string(got))
	}

	// 7. `usage --provider agy --refresh --json` exercises real fake `agy usage --json`.
	code, out, errOut = runBin(t, bin, env, "usage", "--provider", "agy", "--refresh", "--json")
	if code != 0 || !strings.Contains(out, `"gemini-5h"`) || !strings.Contains(out, `"remaining_pct": 8`) {
		t.Fatalf("agy usage --refresh failed: %d out=%s err=%s", code, out, errOut)
	}

	// 8. Seed usage-cache for inactive accounts & test `rotate` (claude + agy --family gemini / 3p).
	regRaw, _ := os.ReadFile(filepath.Join(dataDir, "registry.json"))
	var regDoc struct {
		Accounts []struct {
			ID       string `json:"id"`
			Provider string `json:"provider"`
			Alias    string `json:"alias"`
		} `json:"accounts"`
	}
	if err := json.Unmarshal(regRaw, &regDoc); err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, a := range regDoc.Accounts {
		ids[a.Provider+":"+a.Alias] = a.ID
	}
	nowUTC := time.Now().UTC()
	cacheDoc := map[string]any{
		"schema_version": 1,
		"entries": map[string]any{
			"claude:" + ids["claude:personal"]: map[string]any{
				"last_good": map[string]any{
					"provider": "claude", "account_id": ids["claude:personal"], "source": "api", "fetched_at": nowUTC,
					"binding_remaining_pct": 5.0,
					"buckets":               []map[string]any{{"id": "5h", "group": "Claude", "window": "5h", "remaining_pct": 5.0}},
				},
				"updated_at": nowUTC,
			},
			"claude:" + ids["claude:work"]: map[string]any{
				"last_good": map[string]any{
					"provider": "claude", "account_id": ids["claude:work"], "source": "api", "fetched_at": nowUTC,
					"binding_remaining_pct": 92.0,
					"buckets":               []map[string]any{{"id": "5h", "group": "Claude", "window": "5h", "remaining_pct": 92.0}},
				},
				"updated_at": nowUTC,
			},
			"agy:" + ids["agy:paygo"]: map[string]any{
				"last_good": map[string]any{
					"provider": "agy", "account_id": ids["agy:paygo"], "plan": "paygo", "source": "paygo", "fetched_at": nowUTC,
				},
				"updated_at": nowUTC,
			},
			"agy:" + ids["agy:consumer"]: map[string]any{
				"last_good": map[string]any{
					"provider": "agy", "account_id": ids["agy:consumer"], "source": "api", "fetched_at": nowUTC,
					"binding_remaining_pct": 2.0,
					"buckets": []map[string]any{
						{"id": "gemini-5h", "group": "Gemini Models", "window": "5h", "remaining_pct": 88.0},
						{"id": "3p-5h", "group": "Claude and GPT models", "window": "5h", "remaining_pct": 2.0},
					},
				},
				"updated_at": nowUTC,
			},
		},
	}
	cacheRaw, _ := json.MarshalIndent(cacheDoc, "", "  ")
	if err := os.WriteFile(filepath.Join(dataDir, "usage-cache.json"), cacheRaw, 0o600); err != nil {
		t.Fatal(err)
	}

	code, out, errOut = runBin(t, bin, env, "rotate", "--provider", "claude", "--json")
	if code != 0 || !strings.Contains(out, `"switched": true`) || !strings.Contains(out, ids["claude:work"]) {
		t.Fatalf("rotate claude failed: %d out=%s err=%s", code, out, errOut)
	}
	// Active agy:paygo holds on rotate without --force, and rotates back to consumer with --force.
	code, out, _ = runBin(t, bin, env, "rotate", "--provider", "agy", "--family", "gemini", "--json")
	if code != 0 || !strings.Contains(out, `"switched": false`) || !strings.Contains(out, "pay-as-you-go") {
		t.Fatalf("expected active agy paygo to hold without --force: %d out=%s", code, out)
	}
	code, out, errOut = runBin(t, bin, env, "rotate", "--provider", "agy", "--family", "gemini", "--force", "--json")
	if code != 0 || !strings.Contains(out, `"switched": true`) || !strings.Contains(out, ids["agy:consumer"]) {
		t.Fatalf("rotate agy gemini --force failed: %d out=%s err=%s", code, out, errOut)
	}
	// Active agy:consumer is healthy on gemini (88%), exhausted on 3p (2%); best --bucket 3p only falls back to paygo with --include-api-key.
	code, out, _ = runBin(t, bin, env, "rotate", "--provider", "agy", "--family", "gemini", "--json")
	if code != 0 || !strings.Contains(out, `"switched": false`) {
		t.Fatalf("expected agy consumer gemini healthy (no rotate): %d out=%s", code, out)
	}
	code, out, errOut = runBin(t, bin, env, "best", "--provider", "agy", "--bucket", "3p", "--json")
	if code == 0 || !strings.Contains(out, `"ok": false`) || !strings.Contains(out, "no eligible account") {
		t.Fatalf("expected best agy 3p to exclude paygo by default: %d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runBin(t, bin, env, "best", "--provider", "agy", "--bucket", "3p", "--include-api-key", "--json")
	if code != 0 || !strings.Contains(out, `"ok": true`) || !strings.Contains(out, `"switched": true`) || !strings.Contains(out, ids["agy:paygo"]) || !strings.Contains(out, `"api_key_fallback": true`) {
		t.Fatalf("expected best agy 3p --include-api-key to fall back to paygo: %d out=%s err=%s", code, out, errOut)
	}

	// 9. Simulated crash journal -> doctor detects -> rebuild --recover-journal clears it cleanly.
	journalJSON := fmt.Sprintf(`{"provider":"claude","started_at":%q,"target_id":%q,"outgoing_id":%q,"phase":"prepared","surfaces":[]}`,
		nowUTC.Format(time.RFC3339), ids["claude:personal"], ids["claude:work"])
	if err := os.WriteFile(filepath.Join(dataDir, ".journal.json"), []byte(journalJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runBin(t, bin, env, "doctor", "--json")
	if code != 0 || !strings.Contains(out, "pending switch journal") {
		t.Fatalf("doctor did not report pending journal: %d out=%s", code, out)
	}
	code, out, errOut = runBin(t, bin, env, "rebuild", "--recover-journal", "--json")
	if code != 0 || !strings.Contains(out, `"recovered_journal": true`) {
		t.Fatalf("rebuild --recover-journal failed: %d out=%s err=%s", code, out, errOut)
	}

	// 10. Encrypted export & import --purge round-trip.
	passFile := filepath.Join(root, "pass.txt")
	if err := os.WriteFile(passFile, []byte("e2e-export-passphrase\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bundlePath := filepath.Join(root, "export.subhop")
	code, out, errOut = runBin(t, bin, env, "export", "-o", bundlePath, "--passphrase-file", passFile, "--json")
	if code != 0 || !strings.Contains(out, `"subhop-export:v1"`) {
		t.Fatalf("export failed: %d out=%s err=%s", code, out, errOut)
	}
	code, out, errOut = runBin(t, bin, env, "import", bundlePath, "--purge", "--yes", "--passphrase-file", passFile, "--json")
	if code != 0 || !strings.Contains(out, `"imported": 4`) {
		t.Fatalf("import --purge failed: %d out=%s err=%s", code, out, errOut)
	}

	// 11. Completions + dynamic __complete.
	for _, sh := range []string{"bash", "zsh", "fish"} {
		code, out, errOut = runBin(t, bin, env, "completion", sh)
		if code != 0 || !strings.Contains(out, "subhop") {
			t.Fatalf("completion %s failed: %d out=%s err=%s", sh, code, out, errOut)
		}
	}
	code, out, _ = runBin(t, bin, env, "__complete", "accounts", "claude")
	if code != 0 || !strings.Contains(out, "work") || !strings.Contains(out, "personal") {
		t.Fatalf("__complete failed: %d out=%s", code, out)
	}

	// 12. Concurrent stress simulation: 2 parallel `subhop use` racing on the same provider.
	var wg sync.WaitGroup
	errs := make(chan string, 2)
	for _, target := range []string{"work", "personal"} {
		wg.Add(1)
		go func(tgt string) {
			defer wg.Done()
			c, o, e := runBin(t, bin, env, "use", "claude", tgt, "--json")
			if c != 0 {
				errs <- fmt.Sprintf("use %s exited %d: out=%s err=%s", tgt, c, o, e)
			}
		}(target)
	}
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
	// Verify registry & live files remain valid JSON after concurrent race.
	code, out, errOut = runBin(t, bin, env, "doctor", "--json")
	if code != 0 || !strings.Contains(out, `"ok": true`) {
		t.Fatalf("doctor after concurrent switches failed: %d out=%s err=%s", code, out, errOut)
	}
}
