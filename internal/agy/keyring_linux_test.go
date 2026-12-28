//go:build linux

package agy

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/atbe/subhop/internal/provider"
)

func TestLinuxKeyringRoundTripAndUnavailableClassification(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	storeFile := filepath.Join(tmp, "secret.dat")
	fakeTool := filepath.Join(tmp, "secret-tool")
	script := "#!/bin/sh\n" +
		"cmd=$1\n" +
		"shift\n" +
		"user=antigravity\n" +
		"while [ $# -gt 0 ]; do\n" +
		"  if [ \"$1\" = \"username\" ] && [ $# -ge 2 ]; then user=$2; shift 2; continue; fi\n" +
		"  shift\n" +
		"done\n" +
		"target=\"" + storeFile + ".${user}\"\n" +
		"if [ \"$cmd\" = \"store\" ]; then cat > \"$target\"; exit 0; fi\n" +
		"if [ \"$cmd\" = \"lookup\" ]; then if [ -f \"$target\" ]; then cat \"$target\"; exit 0; fi; exit 1; fi\n" +
		"if [ \"$cmd\" = \"clear\" ]; then rm -f \"$target\"; exit 0; fi\n" +
		"exit 1\n"
	if err := os.WriteFile(fakeTool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-dbus")

	lkr := &linuxKeyring{bin: fakeTool}
	if !lkr.Available() || lkr.IsCompact() {
		t.Fatalf("unexpected linuxKeyring flags: avail=%v compact=%v", lkr.Available(), lkr.IsCompact())
	}
	if _, err := lkr.Get(ctx); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("expected ErrKeyringNotFound before store, got %v", err)
	}
	payload := []byte(`{"token":{"access_token":"ya29.kr"}}`)
	if err := lkr.Set(ctx, payload); err != nil {
		t.Fatalf("linuxKeyring.Set: %v", err)
	}
	got, err := lkr.Get(ctx)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("linuxKeyring.Get = %q err=%v", got, err)
	}
	if err := lkr.Delete(ctx); err != nil {
		t.Fatalf("linuxKeyring.Delete: %v", err)
	}
	// Slotted unified user round-trip.
	unifiedPayload := []byte(`{"token":{"access_token":"ya29.kr-uni"},"unified":true}`)
	if err := lkr.SetUser(ctx, KeyringUserUnified, unifiedPayload); err != nil {
		t.Fatalf("linuxKeyring.SetUser(unified): %v", err)
	}
	if gotUni, err := lkr.GetUser(ctx, KeyringUserUnified); err != nil || string(gotUni) != string(unifiedPayload) {
		t.Fatalf("linuxKeyring.GetUser(unified) = %q err=%v", gotUni, err)
	}
	if err := lkr.DeleteUser(ctx, KeyringUserUnified); err != nil {
		t.Fatalf("linuxKeyring.DeleteUser(unified): %v", err)
	}

	// Dead/hung D-Bus socket timeout must classify as ErrKeyringUnavailable (never ErrKeyringNotFound).
	hangTool := filepath.Join(tmp, "secret-tool-hang")
	if err := os.WriteFile(hangTool, []byte("#!/bin/sh\nsleep 2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	shortCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	hangKR := &linuxKeyring{bin: hangTool}
	if _, err := hangKR.Get(shortCtx); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable on Get timeout, got %v", err)
	}

	// Locked keyring collection stderr must classify as ErrKeyringUnavailable.
	lockedTool := filepath.Join(tmp, "secret-tool-locked")
	if err := os.WriteFile(lockedTool, []byte("#!/bin/sh\necho 'Cannot create an item in a locked collection' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	lockedKR := &linuxKeyring{bin: lockedTool}
	if err := lockedKR.Set(ctx, payload); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable on locked collection Set, got %v", err)
	}
	if err := lockedKR.Delete(ctx); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable on locked collection Delete, got %v", err)
	}
}

func TestLinuxKeyringUnavailableFallsBackToFileInAutoMode(t *testing.T) {
	tmp := t.TempDir()
	fakeTool := filepath.Join(tmp, "secret-tool")
	script := "#!/bin/sh\necho 'secret-tool: The name org.freedesktop.secrets was not provided by any .service files' >&2\nexit 1\n"
	if err := os.WriteFile(fakeTool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/fake-headless-bus")
	lkr := &linuxKeyring{bin: fakeTool}
	ctx := context.Background()

	if _, err := lkr.Get(ctx); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable on Get, got %v", err)
	}
	if err := lkr.Set(ctx, []byte(`{"token":{"access_token":"ya29.test"}}`)); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable on Set, got %v", err)
	}
	if err := lkr.Delete(ctx); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("expected ErrKeyringUnavailable on Delete, got %v", err)
	}

	p, _ := newTestProvider(t, lkr)
	p.settings.AgyStorageMode = "auto"

	tfA := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.a1", RefreshToken: "1//a1"},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-hl1", "first@example.com"),
		IDTokenEmail: "first@example.com",
	}
	rawA, _ := MarshalTokenFile(tfA)
	_ = os.WriteFile(p.agyPaths.CLITokenFile, rawA, 0o600)
	if _, err := p.CaptureLive(ctx, "first"); err != nil {
		t.Fatal(err)
	}

	reg, _ := p.vault.LoadRegistry()
	tfB := TokenFile{
		Token:        OAuthToken{AccessToken: "ya29.b1", RefreshToken: "1//b1"},
		AuthMethod:   AuthMethodConsumer,
		IDToken:      makeJWT("sub-hl2", "second@example.com"),
		IDTokenEmail: "second@example.com",
	}
	recB, err := p.storeTokenLocked(reg, tfB, "second", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = p.vault.SaveRegistry(reg)

	// In auto mode, headless D-Bus absence falls back to file-only mode cleanly.
	res, err := p.Switch(ctx, recB.ID, provider.SwitchOptions{})
	if err != nil {
		t.Fatalf("Switch in auto mode should fall back to file-only: %v", err)
	}
	if !res.Switched {
		t.Fatalf("expected Switched=true, got %+v", res)
	}
	if pending, err := p.vault.PendingJournalFor("agy"); err != nil || pending != nil {
		t.Fatalf("expected clean journal after auto fallback, got %+v err=%v", pending, err)
	}

	// Explicit keyring mode MUST still fail loudly when keyring is unavailable.
	p.settings.AgyStorageMode = "keyring"
	reg2, _ := p.vault.LoadRegistry()
	recA, _ := reg2.FindAccount("agy", DeriveSlotID(tfA))
	if _, err := p.Switch(ctx, recA.ID, provider.SwitchOptions{}); err == nil {
		t.Fatal("expected explicit keyring mode to fail when keyring is unavailable")
	}
}
