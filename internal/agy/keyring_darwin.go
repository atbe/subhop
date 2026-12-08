//go:build darwin

package agy

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/atbe/cliswap/internal/provider"
)

type darwinKeyring struct {
	bin string
}

func newPlatformKeyring() Keyring {
	bin, _ := exec.LookPath("security")
	return &darwinKeyring{bin: bin}
}

func (k *darwinKeyring) Available() bool { return k.bin != "" }
func (k *darwinKeyring) IsCompact() bool { return false }

func (k *darwinKeyring) Get(ctx context.Context) ([]byte, error) {
	if !k.Available() {
		return nil, ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "find-generic-password", "-s", KeyringService, "-a", KeyringUser, "-w")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if strings.Contains(stderr.String(), "could not be found") {
			return nil, ErrKeyringNotFound
		}
		return nil, fmt.Errorf("macos keychain read failed: %w", err)
	}
	out := bytes.TrimSpace(stdout.Bytes())
	if len(out) == 0 {
		return nil, ErrKeyringNotFound
	}
	return out, nil
}

func (k *darwinKeyring) Set(ctx context.Context, payload []byte) error {
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Pass secret strictly via `security -i` stdin using hex (-X) so secrets never appear in argv.
	hexVal := hex.EncodeToString(payload)
	script := fmt.Sprintf("add-generic-password -U -s %s -a %s -X %s\n", KeyringService, KeyringUser, hexVal)
	cmd := exec.CommandContext(cctx, k.bin, "-i")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := provider.RedactString(strings.TrimSpace(stderr.String()), string(payload), hexVal)
		if msg != "" {
			return fmt.Errorf("macos keychain write failed: %s", msg)
		}
		return errors.New("macos keychain write failed")
	}
	return nil
}

func (k *darwinKeyring) Delete(ctx context.Context) error {
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "delete-generic-password", "-s", KeyringService, "-a", KeyringUser)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("macos keychain delete failed: %w", err)
	}
	return nil
}
