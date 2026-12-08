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

	"github.com/atbe/cliswap/internal/provider"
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

func (k *linuxKeyring) Get(ctx context.Context) ([]byte, error) {
	if !k.Available() {
		return nil, ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "lookup", "service", KeyringService, "username", KeyringUser)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if stdout.Len() == 0 && strings.TrimSpace(stderr.String()) == "" {
			return nil, ErrKeyringNotFound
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
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Pass secret strictly via stdin (never argv).
	label := fmt.Sprintf("Password for '%s' on '%s'", KeyringUser, KeyringService)
	cmd := exec.CommandContext(cctx, k.bin, "store", "--label="+label, "service", KeyringService, "username", KeyringUser)
	cmd.Stdin = bytes.NewReader(payload)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := provider.RedactString(strings.TrimSpace(stderr.String()), string(payload))
		if msg != "" {
			return fmt.Errorf("secret-tool store failed: %s", msg)
		}
		return errors.New("secret-tool store failed")
	}
	return nil
}

func (k *linuxKeyring) Delete(ctx context.Context) error {
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "clear", "service", KeyringService, "username", KeyringUser)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("secret-tool clear failed: %w", err)
	}
	return nil
}
