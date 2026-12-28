package chaos

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/agy"
	"github.com/atbe/subhop/internal/config"
	"github.com/atbe/subhop/internal/provider"
	"github.com/atbe/subhop/internal/store"
)

type agyChaosEnv struct {
	home  string
	paths config.Paths
	vault *store.Vault
	prov  *agy.Provider
	clock *chaosClock
}

func newAgyChaosEnv(t *testing.T, storageMode string) *agyChaosEnv {
	t.Helper()
	t.Setenv("SUBHOP_AGY_STORAGE", "")

	root := t.TempDir()
	home := filepath.Join(root, "home")
	dataDir := filepath.Join(root, "subhop")
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "antigravity-cli"), 0o700); err != nil {
		t.Fatalf("mkdir agy dir: %v", err)
	}
	paths := config.ResolvePathsFor(home, dataDir)
	settings := config.DefaultSettings()
	settings.AgyStorageMode = storageMode

	vault, err := store.OpenVault(paths, settings)
	if err != nil {
		t.Fatalf("OpenVault: %v", err)
	}
	t.Cleanup(func() { _ = vault.Close() })

	clk := newChaosClock(time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC))
	prov := agy.New(paths, vault, settings)
	prov.SetDesktopDetector(noopDesktopDetector{})
	prov.SetClock(clk.Now)
	return &agyChaosEnv{
		home:  home,
		paths: paths,
		vault: vault,
		prov:  prov,
		clock: clk,
	}
}

// writeFakeSecretTool creates a stateful fake `secret-tool` binary whose behavior
// is controlled by modeFile:
//   - "ok": normal lookup/store/clear backed by dataFile
//   - "dbus_no_service": exits 1 with org.freedesktop.secrets missing error
//   - "locked": exits 1 with locked collection error
//   - "hang": sleeps 5s to trigger D-Bus timeout classification
//   - "fail_store_unavailable": lookup succeeds, store fails with DBusNoService
//   - "fail_store_io": lookup succeeds, store fails with generic backend I/O error
//   - "fail_rollback_io": lookup returns mutated data, store fails with generic I/O error
func writeFakeSecretTool(t *testing.T, dir string) (modeFile, dataFile string) {
	t.Helper()
	modeFile = filepath.Join(dir, "mode")
	dataFile = filepath.Join(dir, "secret.dat")
	binPath := filepath.Join(dir, "secret-tool")

	script := `#!/bin/sh
cmd="$1"
shift
user="antigravity"
while [ $# -gt 0 ]; do
  if [ "$1" = "username" ] && [ $# -ge 2 ]; then
    user="$2"
    shift 2
    continue
  fi
  shift
done
mode=$(cat "` + modeFile + `" 2>/dev/null || echo "ok")
if [ "$user" = "antigravity" ]; then
  data="` + dataFile + `"
else
  data="` + dataFile + `.${user}"
fi

case "$mode" in
  dbus_no_service)
    echo "secret-tool: The name org.freedesktop.secrets was not provided by any .service files" >&2
    exit 1
    ;;
  locked)
    echo "secret-tool: Cannot create an item in a locked collection" >&2
    exit 1
    ;;
  hang)
    exec sleep 5
    ;;
  fail_store_unavailable)
    if [ "$cmd" = "lookup" ]; then
      if [ -f "$data" ]; then cat "$data"; exit 0; fi
      exit 1
    fi
    echo "secret-tool: The name org.freedesktop.secrets was not provided by any .service files" >&2
    exit 1
    ;;
  fail_store_io|fail_rollback_io)
    if [ "$cmd" = "lookup" ]; then
      if [ -f "$data" ]; then cat "$data"; exit 0; fi
      exit 1
    fi
    echo "secret-tool: backend storage write error" >&2
    exit 1
    ;;
  ok)
    case "$cmd" in
      store)
        cat > "$data"
        exit 0
        ;;
      lookup)
        if [ -f "$data" ]; then cat "$data"; exit 0; fi
        exit 1
        ;;
      clear)
        command rm -f "$data"
        exit 0
        ;;
    esac
    ;;
esac
exit 1
`
	if err := os.WriteFile(binPath, []byte(script), 0o700); err != nil {
		t.Fatalf("write fake secret-tool: %v", err)
	}
	if err := os.WriteFile(modeFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("init secret-tool mode: %v", err)
	}
	return modeFile, dataFile
}

func setSecretToolMode(t *testing.T, modeFile, mode string) {
	t.Helper()
	if err := os.WriteFile(modeFile, []byte(mode), 0o600); err != nil {
		t.Fatalf("set secret-tool mode %s: %v", mode, err)
	}
}

// TestChaosKeyringFallbackAndRecoverySecretTool replays KeyringFallbackAndRecovery.tla
// against real internal/agy Linux secret-tool execution across:
//   - DBusNoService (auto degrades cleanly; explicit keyring fails fast pre-mutation)
//   - DeadSocket / hung D-Bus timeout (classifies as ErrKeyringUnavailable, never wedges RecoverJournal)
//   - LockedKeychain (degrades cleanly in auto; non-wedging recovery)
//   - FailsMidWrite with existing keyring token (prevents keyring=A / file=B split-brain, idempotent rollback)
//   - FailsMidRollback (unavailable clears cleanly; hard I/O error retains journal safely until keyring recovers)
//   - Post-SaveRegistry roll-forward recovery
//
// Invariants checked: NoWedgedJournal, NoKeyringFileSplitBrain, AutoModeGracefulDegrade.
func TestChaosKeyringFallbackAndRecoverySecretTool(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("real secret-tool subprocess chaos test runs on linux")
	}

	ctx := context.Background()
	fakeBinDir := t.TempDir()
	modeFile, dataFile := writeFakeSecretTool(t, fakeBinDir)

	t.Setenv("PATH", fakeBinDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/subhop-chaos-dbus")

	env := newAgyChaosEnv(t, "auto")
	ap := env.prov.AgyPaths()
	exp := env.clock.Now().Add(2 * time.Hour)

	tfA := makeAgyTokenFile("sub-kr-a", "kra@example.com", "ya29.kr-a", "1//kr-a", exp)
	tfB := makeAgyTokenFile("sub-kr-b", "krb@example.com", "ya29.kr-b", "1//kr-b", exp)
	rawA, err := agy.MarshalTokenFile(tfA)
	if err != nil {
		t.Fatalf("MarshalTokenFile A: %v", err)
	}
	rawB, err := agy.MarshalTokenFile(tfB)
	if err != nil {
		t.Fatalf("MarshalTokenFile B: %v", err)
	}

	// Capture B first, then A, leaving A active in both file and fake secret-tool keyring.
	if err := os.WriteFile(ap.CLITokenFile, rawB, 0o600); err != nil {
		t.Fatalf("write live B: %v", err)
	}
	if err := os.WriteFile(dataFile, rawB, 0o600); err != nil {
		t.Fatalf("write keyring B: %v", err)
	}
	recB, err := env.prov.CaptureLive(ctx, "kr-b")
	if err != nil {
		t.Fatalf("CaptureLive B: %v", err)
	}

	if err := os.WriteFile(ap.CLITokenFile, rawA, 0o600); err != nil {
		t.Fatalf("write live A: %v", err)
	}
	if err := os.WriteFile(dataFile, rawA, 0o600); err != nil {
		t.Fatalf("write keyring A: %v", err)
	}
	recA, err := env.prov.CaptureLive(ctx, "kr-a")
	if err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}

	// Scenario 1: FailsMidWrite (keyring holds A, store(B) fails with DBusNoService and hard I/O).
	// Must abort and roll back cleanly without creating keyring=A / file=B split-brain!
	for _, failMode := range []string{"fail_store_unavailable", "fail_store_io"} {
		setSecretToolMode(t, modeFile, failMode)
		if _, err := env.prov.Switch(ctx, recB.ID, provider.SwitchOptions{}); err == nil {
			t.Fatalf("mode %s: expected Switch to abort instead of creating split-brain", failMode)
		}
		gotFile, err := os.ReadFile(ap.CLITokenFile)
		if err != nil {
			t.Fatalf("read file after %s: %v", failMode, err)
		}
		gotKR, err := os.ReadFile(dataFile)
		if err != nil {
			t.Fatalf("read keyring after %s: %v", failMode, err)
		}
		if !strings.Contains(string(gotFile), "kra@example.com") || !strings.Contains(string(gotKR), "kra@example.com") {
			t.Fatalf("NoKeyringFileSplitBrain violated (%s): file=%s kr=%s", failMode, gotFile, gotKR)
		}
		if pending, err := env.vault.PendingJournalFor("agy"); err != nil || pending != nil {
			t.Fatalf("NoWedgedJournal violated (%s): pending=%+v err=%v", failMode, pending, err)
		}
	}

	// Scenario 2: DBusNoService in auto mode degrades gracefully to file-only (AutoModeGracefulDegrade).
	setSecretToolMode(t, modeFile, "dbus_no_service")
	res, err := env.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("AutoModeGracefulDegrade violated on DBusNoService: %v", err)
	}
	if !res.Switched || len(res.Warnings) == 0 {
		t.Fatalf("expected Switched=true with keyring fallback warning, got %+v", res)
	}
	gotFile, _ := os.ReadFile(ap.CLITokenFile)
	if !strings.Contains(string(gotFile), "krb@example.com") {
		t.Fatalf("expected file switched to B in auto DBusNoService mode, got %s", gotFile)
	}
	if pending, err := env.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected clean journal after DBusNoService auto switch, got %+v err=%v", pending, err)
	}

	// Scenario 3: Explicit storageMode=keyring fails fast pre-mutation on DBusNoService (no journal written).
	env.prov.SetStorageMode("keyring")
	if _, err := env.prov.Switch(ctx, recA.ID, provider.SwitchOptions{}); err == nil {
		t.Fatal("expected explicit keyring mode to fail fast on DBusNoService")
	}
	if pending, err := env.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("explicit keyring pre-flight failure must not leave journal, got %+v err=%v", pending, err)
	}
	env.prov.SetStorageMode("auto")

	// Scenario 4: Hung / timed-out D-Bus socket (DeadSocket) during RecoverJournal.
	// secret-tool sleeps 5s; RecoverJournal runs with a 250ms deadline so Get/Set
	// classify DeadlineExceeded as ErrKeyringUnavailable and NEVER wedge the journal!
	setSecretToolMode(t, modeFile, "hang")
	bakA, err := env.vault.SaveBackup("journal", "agy", rawA)
	if err != nil {
		t.Fatalf("SaveBackup A: %v", err)
	}
	hungEntry := store.JournalEntry{
		Provider:   "agy",
		TargetID:   recB.ID,
		OutgoingID: recA.ID,
		Phase:      "mutating",
		Surfaces: []store.SurfaceJournal{
			{Surface: "agy_file", Path: ap.CLITokenFile, Existed: true, BackupPath: bakA},
			{Surface: "agy_keyring", Existed: true, BackupPath: bakA},
		},
	}
	if err := env.vault.BeginJournal(hungEntry); err != nil {
		t.Fatalf("BeginJournal hungEntry: %v", err)
	}
	shortCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	if err := env.prov.RecoverJournal(shortCtx, hungEntry); err != nil {
		t.Fatalf("NoWedgedJournal violated on hung D-Bus socket: %v", err)
	}
	if pending, err := env.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected journal cleared on hung D-Bus recovery, got %+v err=%v", pending, err)
	}
	gotFile, _ = os.ReadFile(ap.CLITokenFile)
	if !strings.Contains(string(gotFile), "kra@example.com") {
		t.Fatalf("expected file restored to A during hung D-Bus recovery, got %s", gotFile)
	}

	// Scenario 5: LockedKeychain during RecoverJournal (must also never wedge).
	setSecretToolMode(t, modeFile, "locked")
	if err := os.WriteFile(ap.CLITokenFile, rawB, 0o600); err != nil {
		t.Fatalf("write live B: %v", err)
	}
	if err := env.vault.BeginJournal(hungEntry); err != nil {
		t.Fatalf("BeginJournal lockedEntry: %v", err)
	}
	if err := env.prov.RecoverJournal(ctx, hungEntry); err != nil {
		t.Fatalf("NoWedgedJournal violated on LockedKeychain: %v", err)
	}
	if pending, err := env.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected journal cleared on LockedKeychain recovery, got %+v err=%v", pending, err)
	}

	// Scenario 6: FailsMidRollback with hard non-unavailable I/O error when keyring was
	// mutated to B: RecoverJournal MUST retain journal (preventing silent split-brain)
	// until keyring returns to healthy, then retry heals both keyring and file cleanly!
	if err := os.WriteFile(ap.CLITokenFile, rawB, 0o600); err != nil {
		t.Fatalf("write live B: %v", err)
	}
	if err := os.WriteFile(dataFile, rawB, 0o600); err != nil {
		t.Fatalf("write keyring B: %v", err)
	}
	setSecretToolMode(t, modeFile, "fail_rollback_io")
	if err := env.vault.BeginJournal(hungEntry); err != nil {
		t.Fatalf("BeginJournal fail_rollback_io: %v", err)
	}
	if err := env.prov.RecoverJournal(ctx, hungEntry); err == nil {
		t.Fatal("expected hard non-unavailable keyring I/O error during rollback to retain journal")
	}
	if pending, err := env.vault.PendingJournalFor("agy"); err != nil || pending == nil {
		t.Fatalf("expected journal retained during hard keyring rollback I/O failure, got %+v err=%v", pending, err)
	}
	// Keyring recovers -> retry RecoverJournal heals both surfaces and clears journal.
	setSecretToolMode(t, modeFile, "ok")
	if err := env.prov.RecoverJournal(ctx, hungEntry); err != nil {
		t.Fatalf("RecoverJournal after keyring recovery failed: %v", err)
	}
	if pending, err := env.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected journal cleared after healed rollback, got %+v err=%v", pending, err)
	}
	gotFile, _ = os.ReadFile(ap.CLITokenFile)
	gotKR, _ := os.ReadFile(dataFile)
	if !strings.Contains(string(gotFile), "kra@example.com") || !strings.Contains(string(gotKR), "kra@example.com") {
		t.Fatalf("expected both file and keyring restored to A, file=%s kr=%s", gotFile, gotKR)
	}

	// Scenario 7: Post-SaveRegistry crash before journal commit -> RecoverJournal rolls forward to B.
	env.vault.SetBeforeCommitJournalHook(func(prov string) error {
		if prov == "agy" {
			return errors.New("injected crash before agy journal commit")
		}
		return nil
	})
	resRF, err := env.prov.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil || !resRF.Switched {
		t.Fatalf("Switch B with journal commit fault: res=%+v err=%v", resRF, err)
	}
	env.vault.SetBeforeCommitJournalHook(nil)
	pendingRF, err := env.vault.PendingJournalFor("agy")
	if err != nil || pendingRF == nil {
		t.Fatalf("expected pending agy journal after post-SaveRegistry fault, got %+v err=%v", pendingRF, err)
	}
	if err := env.prov.RecoverJournal(ctx, *pendingRF); err != nil {
		t.Fatalf("RecoverJournal roll-forward failed: %v", err)
	}
	gotFile, _ = os.ReadFile(ap.CLITokenFile)
	gotKR, _ = os.ReadFile(dataFile)
	if !strings.Contains(string(gotFile), "krb@example.com") || !strings.Contains(string(gotKR), "krb@example.com") {
		t.Fatalf("expected roll-forward to keep B in file+keyring, file=%s kr=%s", gotFile, gotKR)
	}
}

type compactWinCredKeyring struct {
	data []byte
}

func (c *compactWinCredKeyring) Available() bool { return true }
func (c *compactWinCredKeyring) IsCompact() bool { return true }
func (c *compactWinCredKeyring) Get(context.Context) ([]byte, error) {
	if len(c.data) == 0 {
		return nil, agy.ErrKeyringNotFound
	}
	return append([]byte(nil), c.data...), nil
}
func (c *compactWinCredKeyring) Set(_ context.Context, payload []byte) error {
	c.data = append([]byte(nil), payload...)
	return nil
}
func (c *compactWinCredKeyring) Delete(context.Context) error {
	c.data = nil
	return nil
}

// TestChaosKeyringWinCredTooLargePreFlightPreventsSplitBrain replays the
// WinCredTooLarge trace from KeyringFallbackAndRecovery.tla on every OS:
// oversized target payloads exceeding 2560B MUST be rejected before any live
// file write or journal creation so keyring=A and file=A never split-brain.
func TestChaosKeyringWinCredTooLargePreFlightPreventsSplitBrain(t *testing.T) {
	ctx := context.Background()
	env := newAgyChaosEnv(t, "auto")
	kr := &compactWinCredKeyring{}
	env.prov.SetKeyring(kr)
	ap := env.prov.AgyPaths()
	exp := env.clock.Now().Add(2 * time.Hour)

	tfA := makeAgyTokenFile("sub-win-a", "wina@example.com", "ya29.win-a", "1//win-a", exp)
	rawA, _ := agy.MarshalTokenFile(tfA)
	if err := os.WriteFile(ap.CLITokenFile, rawA, 0o600); err != nil {
		t.Fatalf("write A: %v", err)
	}
	_ = kr.Set(ctx, rawA)
	if _, err := env.prov.CaptureLive(ctx, "win-a"); err != nil {
		t.Fatalf("CaptureLive A: %v", err)
	}

	// Target B has an oversized access_token that exceeds WinCredMaxBytes (2560B) even after compacting.
	tfHuge := makeAgyTokenFile("sub-win-b", "winb@example.com", "ya29."+strings.Repeat("x", 3000), "1//win-b", exp)
	rawHuge, _ := agy.MarshalTokenFile(tfHuge)
	if err := os.WriteFile(ap.CLITokenFile, rawHuge, 0o600); err != nil {
		t.Fatalf("write huge B: %v", err)
	}
	// Temporarily capture with file-only so B lands in vault, then restore A as live + keyring.
	env.prov.SetStorageMode("file")
	recHuge, err := env.prov.CaptureLive(ctx, "win-huge")
	if err != nil {
		t.Fatalf("CaptureLive huge B: %v", err)
	}
	env.prov.SetStorageMode("auto")
	if err := os.WriteFile(ap.CLITokenFile, rawA, 0o600); err != nil {
		t.Fatalf("restore live A: %v", err)
	}
	_ = kr.Set(ctx, rawA)

	_, err = env.prov.Switch(ctx, recHuge.ID, provider.SwitchOptions{})
	if !errors.Is(err, agy.ErrWinCredTooLarge) {
		t.Fatalf("expected ErrWinCredTooLarge pre-flight rejection, got %v", err)
	}
	gotFile, _ := os.ReadFile(ap.CLITokenFile)
	if !strings.Contains(string(gotFile), "wina@example.com") || !strings.Contains(string(kr.data), "wina@example.com") {
		t.Fatalf("NoKeyringFileSplitBrain violated on WinCredTooLarge: file=%s kr=%s", gotFile, kr.data)
	}
	if pending, err := env.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("WinCredTooLarge pre-flight must not create journal, got %+v err=%v", pending, err)
	}
}
