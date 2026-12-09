//go:build linux

package codex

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

func (k *linuxKeyring) Get(ctx context.Context, service, account string) ([]byte, error) {
	if !k.Available() {
		return nil, ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "lookup", "service", service, "username", account)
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

func (k *linuxKeyring) Set(ctx context.Context, service, account string, payload []byte) error {
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Pass secret strictly via stdin (never argv).
	label := fmt.Sprintf("Password for '%s' on '%s'", account, service)
	cmd := exec.CommandContext(cctx, k.bin, "store", "--label="+label, "service", service, "username", account)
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

func (k *linuxKeyring) Delete(ctx context.Context, service, account string) error {
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "clear", "service", service, "username", account)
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
