//go:build linux

package agy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/atbe/subhop/internal/provider"
)

type linuxKeyring struct {
	bin string
}

func newPlatformKeyring() Keyring {
	bin, _ := exec.LookPath("secret-tool")
	return &linuxKeyring{bin: bin}
}

func (k *linuxKeyring) Available() bool {
	if k.bin == "" {
		return false
	}
	return strings.TrimSpace(os.Getenv("DBUS_SESSION_BUS_ADDRESS")) != ""
}

func (k *linuxKeyring) IsCompact() bool { return false }

// isLinuxKeyringUnavailable reports whether secret-tool failed because no
// D-Bus Secret Service daemon is reachable (common on headless Linux/SSH).
func isLinuxKeyringUnavailable(stderr string) bool {
	low := strings.ToLower(strings.TrimSpace(stderr))
	if low == "" {
		return false
	}
	markers := []string{
		"org.freedesktop.secrets",
		"not provided by any .service files",
		"cannot autolaunch d-bus",
		"cannot spawn",
		"failed to connect to socket",
		"connection refused",
		"no such file or directory",
		"serviceunknown",
		"dbus_session_bus_address",
		"collection is locked",
		"locked collection",
		"prompt was dismissed",
		"no such interface",
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func (k *linuxKeyring) Get(ctx context.Context) ([]byte, error) {
	return k.GetUser(ctx, KeyringUser)
}

func (k *linuxKeyring) GetUser(ctx context.Context, user string) ([]byte, error) {
	if !k.Available() {
		return nil, ErrKeyringUnavailable
	}
	user = normalizeKeyringUser(user)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "lookup", "service", KeyringService, "username", user)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: secret-tool lookup timed out", ErrKeyringUnavailable)
		}
		errMsg := strings.TrimSpace(stderr.String())
		if stdout.Len() == 0 && errMsg == "" {
			return nil, ErrKeyringNotFound
		}
		if isLinuxKeyringUnavailable(errMsg) {
			return nil, fmt.Errorf("%w: %s", ErrKeyringUnavailable, errMsg)
		}
		return nil, fmt.Errorf("secret-tool lookup failed: %w", err)
	}
	out := bytes.TrimSpace(stdout.Bytes())
	if len(out) == 0 {
		return nil, ErrKeyringNotFound
	}
	return out, nil
}

func (k *linuxKeyring) Set(ctx context.Context, payload []byte) error {
	return k.SetUser(ctx, KeyringUser, payload)
}

func (k *linuxKeyring) SetUser(ctx context.Context, user string, payload []byte) error {
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	user = normalizeKeyringUser(user)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Pass secret strictly via stdin (never argv).
	label := fmt.Sprintf("Password for '%s' on '%s'", user, KeyringService)
	cmd := exec.CommandContext(cctx, k.bin, "store", "--label="+label, "service", KeyringService, "username", user)
	cmd.Stdin = bytes.NewReader(payload)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w: secret-tool store timed out", ErrKeyringUnavailable)
		}
		msg := provider.RedactString(strings.TrimSpace(stderr.String()), string(payload))
		if isLinuxKeyringUnavailable(msg) {
			return fmt.Errorf("%w: %s", ErrKeyringUnavailable, msg)
		}
		if msg != "" {
			return fmt.Errorf("secret-tool store failed: %s", msg)
		}
		return errors.New("secret-tool store failed")
	}
	return nil
}

func (k *linuxKeyring) Delete(ctx context.Context) error {
	return k.DeleteUser(ctx, KeyringUser)
}

func (k *linuxKeyring) DeleteUser(ctx context.Context, user string) error {
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	user = normalizeKeyringUser(user)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "clear", "service", KeyringService, "username", user)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w: secret-tool clear timed out", ErrKeyringUnavailable)
		}
		errMsg := strings.TrimSpace(stderr.String())
		if isLinuxKeyringUnavailable(errMsg) {
			return fmt.Errorf("%w: %s", ErrKeyringUnavailable, errMsg)
		}
		return fmt.Errorf("secret-tool clear failed: %w", err)
	}
	return nil
}
