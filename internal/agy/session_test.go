package agy

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

func makeSessionTokenFile(email, sub, authMethod, projectID, access, refresh string, exp time.Time) TokenFile {
	return TokenFile{
		Token: OAuthToken{
			AccessToken:  access,
			RefreshToken: refresh,
			TokenType:    "Bearer",
			Expiry:       exp.UTC().Format(time.RFC3339),
		},
		IDToken:      makeJWT(sub, email),
		IDTokenEmail: email,
		AuthMethod:   authMethod,
		ProjectID:    projectID,
	}
}

func TestAgyRunIsolatedAntiClobber(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub test")
	}
	ctx := context.Background()
	p, _ := newTestProvider(t, &mockKeyring{available: false})

	// Capture Account A and Account B into the vault.
	tfA := makeSessionTokenFile("a@example.com", "sub-a", AuthMethodConsumer, "", "ya29.A_INITIAL_ACCESS", "1//A_INITIAL_REFRESH", time.Now().Add(time.Hour))
	bA, _ := MarshalTokenFile(tfA)
	_ = store.WriteFileAtomic(p.agyPaths.CLITokenFile, bA, 0o600)
	recA, err := p.CaptureLive(ctx, "acct-a")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}

	tfB := makeSessionTokenFile("b@example.com", "sub-b", AuthMethodConsumer, "", "ya29.B_INITIAL_ACCESS", "1//B_INITIAL_REFRESH", time.Now().Add(time.Hour))
	bB, _ := MarshalTokenFile(tfB)
	_ = store.WriteFileAtomic(p.agyPaths.CLITokenFile, bB, 0o600)
	recB, err := p.CaptureLive(ctx, "acct-b")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	// Switch active default to A first.
	if _, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch to A: %v", err)
	}

	// Coordination files so fake agy running on A pauses while parent switches default to B,
	// then fake agy refreshes A's token inside its isolated profile HOME.
	syncDir := t.TempDir()
	startedFlag := filepath.Join(syncDir, "a-started")
	switchedFlag := filepath.Join(syncDir, "b-switched")

	refreshedA := makeSessionTokenFile("a@example.com", "sub-a", AuthMethodConsumer, "", "ya29.A_REFRESHED_ACCESS", "1//A_REFRESHED_REFRESH", time.Now().Add(2*time.Hour))
	refreshedABytes, _ := MarshalTokenFile(refreshedA)
	refreshedAFile := filepath.Join(syncDir, "a-refreshed.json")
	if err := os.WriteFile(refreshedAFile, refreshedABytes, 0o600); err != nil {
		t.Fatal(err)
	}

	fakeAgy := filepath.Join(syncDir, "fake-agy.sh")
	script := `#!/bin/sh
set -eu
if [ "${AGY_CLI_FORCE_FILE_TOKEN_STORAGE:-}" != "1" ]; then
  echo "missing AGY_CLI_FORCE_FILE_TOKEN_STORAGE=1" >&2
  exit 11
fi
tok="$HOME/.gemini/antigravity-cli/antigravity-oauth-token"
if [ ! -f "$tok" ]; then
  echo "missing isolated token file $tok" >&2
  exit 12
fi
touch "` + startedFlag + `"
i=0
while [ ! -f "` + switchedFlag + `" ] && [ $i -lt 200 ]; do
  sleep 0.02
  i=$((i+1))
done
cp "` + refreshedAFile + `" "$tok"
exit 0
`
	if err := os.WriteFile(fakeAgy, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	p.agyBin = fakeAgy
	var stdout, stderr bytes.Buffer
	p.stdout = &stdout
	p.stderr = &stderr

	done := make(chan error, 1)
	go func() {
		code, runErr := p.RunIsolated(ctx, recA, []string{"--print", "hi"}, false)
		if runErr != nil {
			done <- runErr
			return
		}
		if code != 0 {
			done <- os.ErrInvalid
			return
		}
		done <- nil
	}()

	// Wait for isolated A process to start.
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(startedFlag); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(startedFlag); err != nil {
		t.Fatalf("fake agy did not start: stderr=%q", stderr.String())
	}

	// Switch active default to B while A is actively running!
	if _, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch to B while A running: %v", err)
	}
	regMid, _ := p.vault.LoadRegistry()
	genAfterB := regMid.ActiveGen("agy")

	// Signal A to perform its simulated token refresh and exit.
	if err := os.WriteFile(switchedFlag, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("RunIsolated A failed: %v stderr=%q", err, stderr.String())
	}

	// 1. Native ~/.gemini/antigravity-cli/antigravity-oauth-token MUST still hold B (zero clobber!).
	liveBytes, err := os.ReadFile(p.agyPaths.CLITokenFile)
	if err != nil {
		t.Fatalf("read native token file: %v", err)
	}
	liveTF, err := ParseTokenFile(liveBytes)
	if err != nil {
		t.Fatalf("parse native token file: %v", err)
	}
	if liveTF.Email() != "b@example.com" || liveTF.Token.AccessToken != "ya29.B_INITIAL_ACCESS" {
		t.Fatalf("native token file was clobbered: email=%q", liveTF.Email())
	}

	// 2. Account B's vault snapshot MUST remain 100% intact.
	rawSnapB, err := p.vault.ReadSnapshot("agy", recB.ID)
	if err != nil {
		t.Fatalf("read B snapshot: %v", err)
	}
	envB, err := ParseSnapshot(rawSnapB)
	if err != nil {
		t.Fatalf("parse B snapshot: %v", err)
	}
	if envB.Credential.Token.AccessToken != "ya29.B_INITIAL_ACCESS" || envB.Credential.Email() != "b@example.com" {
		t.Fatalf("B vault snapshot was clobbered: email=%q", envB.Credential.Email())
	}

	// 3. Account A's vault snapshot MUST have captured A's refreshed token.
	rawSnapA, err := p.vault.ReadSnapshot("agy", recA.ID)
	if err != nil {
		t.Fatalf("read A snapshot: %v", err)
	}
	envA, err := ParseSnapshot(rawSnapA)
	if err != nil {
		t.Fatalf("parse A snapshot: %v", err)
	}
	if envA.Credential.Token.AccessToken != "ya29.A_REFRESHED_ACCESS" || envA.Credential.Token.RefreshToken != "1//A_REFRESHED_REFRESH" {
		t.Fatalf("A vault snapshot did not capture refreshed token")
	}

	// 4. Registry active pointer & ActivationGen MUST still point to B unchanged.
	regAfter, err := p.vault.LoadRegistry()
	if err != nil {
		t.Fatalf("LoadRegistry: %v", err)
	}
	if regAfter.Providers["agy"].ActiveID != recB.ID {
		t.Fatalf("ActiveID = %q, want %q", regAfter.Providers["agy"].ActiveID, recB.ID)
	}
	if regAfter.ActiveGen("agy") != genAfterB {
		t.Fatalf("A sync-back mutated ActivationGen: %d != %d", regAfter.ActiveGen("agy"), genAfterB)
	}
}

func TestAgyRunExactIDResumeHandoffAndOptIn(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell stub test")
	}
	ctx := context.Background()
	p, _ := newTestProvider(t, &mockKeyring{available: false})

	tfA := makeSessionTokenFile("a@example.com", "sub-a", AuthMethodConsumer, "", "ya29.A_HANDOFF", "1//A_HANDOFF", time.Now().Add(time.Hour))
	bA, _ := MarshalTokenFile(tfA)
	_ = store.WriteFileAtomic(p.agyPaths.CLITokenFile, bA, 0o600)
	recA, err := p.CaptureLive(ctx, "acct-a")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}

	tfB := makeSessionTokenFile("b@example.com", "sub-b", AuthMethodConsumer, "", "ya29.B_HANDOFF", "1//B_HANDOFF", time.Now().Add(time.Hour))
	bB, _ := MarshalTokenFile(tfB)
	_ = store.WriteFileAtomic(p.agyPaths.CLITokenFile, bB, 0o600)
	recB, err := p.CaptureLive(ctx, "acct-b")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	if _, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch A: %v", err)
	}

	// Helper to run a two-turn handoff where turn 1 runs on A, triggers a registry switch to B
	// while A is alive, writes exact conversation marker, exits 0, and verifies turn 2 on B.
	runHandoffCase := func(t *testing.T, crossAccountResume bool, failTurn2 bool) (invocations []string, stderrOut string, exitCode int) {
		t.Helper()
		if _, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{Force: true}); err != nil {
			t.Fatalf("reset switch A: %v", err)
		}
		tmp := t.TempDir()
		logFile := filepath.Join(tmp, "invocations.log")
		turn1Ready := filepath.Join(tmp, "turn1-ready")
		turn1Go := filepath.Join(tmp, "turn1-go")

		failFlag := "0"
		if failTurn2 {
			failFlag = "1"
		}

		fakeAgy := filepath.Join(tmp, "fake-agy.sh")
		script := `#!/bin/sh
set -eu
printf '%s|%s\n' "${SUBHOP_AGY_PROFILE_ID:-}" "$*" >> "` + logFile + `"
if [ "${SUBHOP_AGY_PROFILE_ID:-}" = "` + recA.ID + `" ]; then
  printf 'conv-exact-999\n' > "$HOME/` + agyLastConversationFile + `"
  touch "` + turn1Ready + `"
  i=0
  while [ ! -f "` + turn1Go + `" ] && [ $i -lt 1000 ]; do
    sleep 0.02
    i=$((i+1))
  done
  exit 0
fi
if [ "` + failFlag + `" = "1" ]; then
  exit 7
fi
exit 0
`
		if err := os.WriteFile(fakeAgy, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}

		p.agyBin = fakeAgy
		var stderr bytes.Buffer
		p.stderr = &stderr

		type runRes struct {
			code int
			err  error
		}
		ch := make(chan runRes, 1)
		go func() {
			code, rerr := p.Run(ctx, recA, provider.RunOptions{
				Args:               []string{"--continue", "--model", "gemini-4-neon"},
				FollowActive:       true,
				CrossAccountResume: crossAccountResume,
			})
			ch <- runRes{code: code, err: rerr}
		}()

		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(turn1Ready); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := os.Stat(turn1Ready); err != nil {
			t.Fatalf("turn 1 never started")
		}

		if _, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{}); err != nil {
			t.Fatalf("Switch to B during turn 1: %v", err)
		}
		if err := os.WriteFile(turn1Go, []byte("ok"), 0o600); err != nil {
			t.Fatal(err)
		}

		got := <-ch
		if got.err != nil {
			t.Fatalf("Run returned unexpected err: %v", got.err)
		}
		rawLog, err := os.ReadFile(logFile)
		if err != nil {
			t.Fatalf("read invocations log: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(rawLog)), "\n")
		return lines, stderr.String(), got.code
	}

	// Case 1: CrossAccountResume=true -> turn 2 runs on B with exact --resume conv-exact-999 and NO --continue.
	lines, _, code := runHandoffCase(t, true, false)
	if code != 0 || len(lines) != 2 {
		t.Fatalf("cross-account resume: code=%d lines=%v", code, lines)
	}
	if !strings.HasPrefix(lines[1], recB.ID+"|") {
		t.Fatalf("turn 2 did not run on B: %q", lines[1])
	}
	if !strings.Contains(lines[1], "--resume conv-exact-999") {
		t.Fatalf("turn 2 missing exact --resume conv-exact-999: %q", lines[1])
	}
	if strings.Contains(lines[1], "--continue") {
		t.Fatalf("turn 2 must strip ambiguous --continue on handoff: %q", lines[1])
	}

	// Case 2: CrossAccountResume=false (default) -> turn 2 runs on B WITHOUT --resume and logs opt-in notice.
	lines, stderrOut, code := runHandoffCase(t, false, false)
	if code != 0 || len(lines) != 2 {
		t.Fatalf("default handoff: code=%d lines=%v", code, lines)
	}
	if strings.Contains(lines[1], "--resume") {
		t.Fatalf("default handoff must not pass cross-account --resume: %q", lines[1])
	}
	if !strings.Contains(stderrOut, "--cross-account-resume") {
		t.Fatalf("expected opt-in notice on stderr, got %q", stderrOut)
	}

	// Case 3: CrossAccountResume=true fails on turn 2 -> preserves original session notice & returns child exit code.
	_, stderrOut, code = runHandoffCase(t, true, true)
	if code != 7 {
		t.Fatalf("expected exit code 7 on failed cross-account resume, got %d", code)
	}
	if !strings.Contains(stderrOut, "original conversation preserved") {
		t.Fatalf("expected preservation notice on stderr, got %q", stderrOut)
	}
}

func TestAgyDoctorActiveDrift(t *testing.T) {
	ctx := context.Background()
	p, _ := newTestProvider(t, &mockKeyring{available: false})

	tfA := makeSessionTokenFile("a@example.com", "sub-a", AuthMethodConsumer, "", "ya29.DRIFT_A", "1//DRIFT_A", time.Now().Add(time.Hour))
	bA, _ := MarshalTokenFile(tfA)
	_ = store.WriteFileAtomic(p.agyPaths.CLITokenFile, bA, 0o600)
	recA, err := p.CaptureLive(ctx, "acct-a")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}

	tfB := makeSessionTokenFile("b@example.com", "sub-b", AuthMethodConsumer, "", "ya29.DRIFT_B", "1//DRIFT_B", time.Now().Add(time.Hour))
	bB, _ := MarshalTokenFile(tfB)
	_ = store.WriteFileAtomic(p.agyPaths.CLITokenFile, bB, 0o600)
	recB, err := p.CaptureLive(ctx, "acct-b")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	if _, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{}); err != nil {
		t.Fatalf("Switch B: %v", err)
	}
	reg, _ := p.vault.LoadRegistry()

	findCheck := func(checks []provider.DoctorCheck, name string) (provider.DoctorCheck, bool) {
		for _, c := range checks {
			if c.Name == name {
				return c, true
			}
		}
		return provider.DoctorCheck{}, false
	}

	// Clean: native file holds B, registry active is B -> ok.
	c, ok := findCheck(p.Doctor(ctx, reg), "agy.active_drift")
	if !ok || c.Status != "ok" {
		t.Fatalf("expected agy.active_drift ok, got %+v (found=%v)", c, ok)
	}

	// Simulate an unmanaged running agy process on A clobbering the native token file.
	if err := store.WriteFileAtomic(p.agyPaths.CLITokenFile, bA, 0o600); err != nil {
		t.Fatal(err)
	}
	c, ok = findCheck(p.Doctor(ctx, reg), "agy.active_drift")
	if !ok || c.Status != "warn" {
		t.Fatalf("expected agy.active_drift warn after clobber, got %+v (found=%v)", c, ok)
	}
	if !strings.Contains(c.Detail, recA.ID) || !strings.Contains(c.Detail, recB.ID) {
		t.Fatalf("expected drift detail to identify %s and %s, got %q", recA.ID, recB.ID, c.Detail)
	}

	// Also confirm buildAgyChildArgs & extractResumeFlagValue edge cases.
	if got := extractResumeFlagValue([]string{"-r=conv-1"}); got != "conv-1" {
		t.Fatalf("extractResumeFlagValue(-r=) = %q", got)
	}
	if got := extractResumeFlagValue([]string{"--conversation", "conv-2"}); got != "conv-2" {
		t.Fatalf("extractResumeFlagValue(--conversation) = %q", got)
	}
	args := buildAgyChildArgs([]string{"-c", "--resume=old", "--model", "m1"}, "new-id", true)
	gotJSON, _ := json.Marshal(args)
	if string(gotJSON) != `["--model","m1","--resume","new-id"]` {
		t.Fatalf("buildAgyChildArgs = %s", gotJSON)
	}
}
