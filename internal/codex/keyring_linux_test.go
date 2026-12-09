//go:build linux

package codex

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxKeyringUnavailableDetection(t *testing.T) {
	cases := []struct {
		stderr string
		want   bool
	}{
		{"", false},
		{"Cannot autolaunch D-Bus without X11 $DISPLAY", true},
		{"The name org.freedesktop.secrets was not provided by any .service files", true},
		{"Collection is locked", true},
		{"unknown permission error", false},
	}
	for _, tc := range cases {
		if got := isLinuxKeyringUnavailable(tc.stderr); got != tc.want {
			t.Fatalf("isLinuxKeyringUnavailable(%q) = %v, want %v", tc.stderr, got, tc.want)
		}
	}

	// Without secret-tool binary, all operations return ErrKeyringUnavailable.
	kr := &linuxKeyring{bin: ""}
	if kr.Available() {
		t.Fatalf("expected Available() == false when bin is empty")
	}
	ctx := context.Background()
	if _, err := kr.Get(ctx, KeyringService, "cli|test"); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("Get err = %v, want ErrKeyringUnavailable", err)
	}
	if err := kr.Set(ctx, KeyringService, "cli|test", []byte(`{}`)); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("Set err = %v, want ErrKeyringUnavailable", err)
	}
	if err := kr.Delete(ctx, KeyringService, "cli|test"); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("Delete err = %v, want ErrKeyringUnavailable", err)
	}
}

func TestLinuxKeyringFakeSecretToolRoundTrip(t *testing.T) {
	tmp := t.TempDir()
	storeFile := filepath.Join(tmp, "secret.bin")
	modeFile := filepath.Join(tmp, "mode.txt")
	fakeBin := filepath.Join(tmp, "secret-tool")

	script := fmt.Sprintf(`#!/bin/sh
mode=""
if [ -f %q ]; then mode=$(cat %q); fi
if [ "$mode" = "unavail" ]; then
  echo "Cannot autolaunch D-Bus" >&2
  exit 1
fi
if [ "$mode" = "fail" ]; then
  echo "unexpected keyring error" >&2
  exit 1
fi
cmd="$1"
case "$cmd" in
  store)
    cat > %q
    exit 0
    ;;
  lookup)
    if [ ! -f %q ]; then
      exit 1
    fi
    cat %q
    exit 0
    ;;
  clear)
    rm -f %q
    exit 0
    ;;
esac
exit 1
`, modeFile, modeFile, storeFile, storeFile, storeFile, storeFile)
	if err := os.WriteFile(fakeBin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/subhop-fake-dbus")

	kr := &linuxKeyring{bin: fakeBin}
	if !kr.Available() {
		t.Fatalf("expected Available() == true with fake secret-tool and DBUS_SESSION_BUS_ADDRESS")
	}
	ctx := context.Background()

	// Not found before store.
	if _, err := kr.Get(ctx, KeyringService, "cli|abc"); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("Get before store = %v, want ErrKeyringNotFound", err)
	}

	// Store + Get + Delete round-trip.
	want := `{"auth_mode":"chatgpt","tokens":{"access_token":"tok"}}`
	if err := kr.Set(ctx, KeyringService, "cli|abc", []byte(want)); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := kr.Get(ctx, KeyringService, "cli|abc")
	if err != nil || string(got) != want {
		t.Fatalf("Get = %q err=%v", string(got), err)
	}
	if err := kr.Delete(ctx, KeyringService, "cli|abc"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := kr.Get(ctx, KeyringService, "cli|abc"); !errors.Is(err, ErrKeyringNotFound) {
		t.Fatalf("Get after delete = %v, want ErrKeyringNotFound", err)
	}

	// Unavailable D-Bus error maps to ErrKeyringUnavailable across Get/Set/Delete.
	_ = os.WriteFile(modeFile, []byte("unavail"), 0o600)
	if _, err := kr.Get(ctx, KeyringService, "cli|abc"); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("Get unavail = %v", err)
	}
	if err := kr.Set(ctx, KeyringService, "cli|abc", []byte(want)); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("Set unavail = %v", err)
	}
	if err := kr.Delete(ctx, KeyringService, "cli|abc"); !errors.Is(err, ErrKeyringUnavailable) {
		t.Fatalf("Delete unavail = %v", err)
	}

	// Generic error path.
	_ = os.WriteFile(modeFile, []byte("fail"), 0o600)
	if _, err := kr.Get(ctx, KeyringService, "cli|abc"); err == nil || strings.Contains(err.Error(), "tok") {
		t.Fatalf("expected generic Get error without secret leak, got %v", err)
	}
	if err := kr.Set(ctx, KeyringService, "cli|abc", []byte(want)); err == nil || strings.Contains(err.Error(), "tok") {
		t.Fatalf("expected generic Set error without secret leak, got %v", err)
	}
	if err := kr.Delete(ctx, KeyringService, "cli|abc"); err == nil {
		t.Fatalf("expected generic Delete error")
	}
}
