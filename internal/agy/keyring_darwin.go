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

	"github.com/atbe/subhop/internal/provider"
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

func isDarwinKeyringUnavailable(stderr string, cctx context.Context) bool {
	if errors.Is(cctx.Err(), context.DeadlineExceeded) {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(stderr))
	if low == "" {
		return false
	}
	markers := []string{
		"user interaction is not allowed",
		"errsecinteractionnotallowed",
		"keychain is locked",
		"no such keychain",
		"not a valid keychain",
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func (k *darwinKeyring) Get(ctx context.Context) ([]byte, error) {
	return k.GetUser(ctx, KeyringUser)
}

func (k *darwinKeyring) GetUser(ctx context.Context, user string) ([]byte, error) {
	if !k.Available() {
		return nil, ErrKeyringUnavailable
	}
	user = normalizeKeyringUser(user)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "find-generic-password", "-s", KeyringService, "-a", user, "-w")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if strings.Contains(errMsg, "could not be found") {
			return nil, ErrKeyringNotFound
		}
		if isDarwinKeyringUnavailable(errMsg, cctx) {
			return nil, fmt.Errorf("%w: %s", ErrKeyringUnavailable, errMsg)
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
	return k.SetUser(ctx, KeyringUser, payload)
}

func (k *darwinKeyring) SetUser(ctx context.Context, user string, payload []byte) error {
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	user = normalizeKeyringUser(user)
	if strings.ContainsAny(user, " \t\r\n\"'") {
		return fmt.Errorf("invalid macos keychain account name %q", user)
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Pass secret strictly via `security -i` stdin using hex (-X) so secrets never appear in argv.
	hexVal := hex.EncodeToString(payload)
	script := fmt.Sprintf("add-generic-password -U -s %s -a %s -X %s\n", KeyringService, user, hexVal)
	cmd := exec.CommandContext(cctx, k.bin, "-i")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := provider.RedactString(strings.TrimSpace(stderr.String()), string(payload), hexVal)
		if isDarwinKeyringUnavailable(msg, cctx) {
			return fmt.Errorf("%w: %s", ErrKeyringUnavailable, msg)
		}
		if msg != "" {
			return fmt.Errorf("macos keychain write failed: %s", msg)
		}
		return errors.New("macos keychain write failed")
	}
	return nil
}

func (k *darwinKeyring) Delete(ctx context.Context) error {
	return k.DeleteUser(ctx, KeyringUser)
}

func (k *darwinKeyring) DeleteUser(ctx context.Context, user string) error {
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	user = normalizeKeyringUser(user)
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "delete-generic-password", "-s", KeyringService, "-a", user)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if strings.Contains(errMsg, "could not be found") {
			return ErrKeyringNotFound
		}
		if isDarwinKeyringUnavailable(errMsg, cctx) {
			return fmt.Errorf("%w: %s", ErrKeyringUnavailable, errMsg)
		}
		return fmt.Errorf("macos keychain delete failed: %w", err)
	}
	return nil
}
