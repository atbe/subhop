//go:build darwin

package claude

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const darwinKeychainTimeout = 5 * time.Second

func isDarwinKeychainUnavailable(stderr string, cctx context.Context) bool {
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

type darwinKeychain struct{}

func newPlatformKeychain() Keychain {
	return &darwinKeychain{}
}

func (k *darwinKeychain) Available() bool {
	_, err := exec.LookPath("security")
	return err == nil
}

func (k *darwinKeychain) Read(ctx context.Context, service, account string) ([]byte, bool, error) {
	args := []string{"find-generic-password", "-s", service}
	if account != "" {
		args = append(args, "-a", account)
	}
	args = append(args, "-w")

	data, found, err := runSecurityRead(ctx, args)
	if err == nil || found || account == "" {
		return data, found, err
	}
	// Fallback without -a in case Claude Code stored the item under a different account label.
	return runSecurityRead(ctx, []string{"find-generic-password", "-s", service, "-w"})
}

func runSecurityRead(ctx context.Context, args []string) ([]byte, bool, error) {
	cctx, cancel := context.WithTimeout(ctx, darwinKeychainTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, "security", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := stderr.String()
		if strings.Contains(errText, "could not be found") || strings.Contains(errText, "SecKeychainSearchCopyNext") {
			return nil, false, nil
		}
		if isDarwinKeychainUnavailable(errText, cctx) {
			return nil, false, fmt.Errorf("%w: %s", ErrKeychainUnavailable, strings.TrimSpace(errText))
		}
		return nil, false, redactKeychainError("read", err, errText)
	}
	decoded := decodeKeychainOutput(stdout.Bytes())
	if len(decoded) == 0 {
		return nil, false, nil
	}
	return decoded, true, nil
}

func redactKeychainError(op string, err error, stderr string, secrets ...string) error {
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		return fmt.Errorf("keychain %s: %w", op, redactSecrets(err, secrets...))
	}
	clean := redactSecretString(msg, secrets...)
	return fmt.Errorf("keychain %s: %s", op, clean)
}

func (k *darwinKeychain) Write(ctx context.Context, service, account string, data []byte) error {
	cctx, cancel := context.WithTimeout(ctx, darwinKeychainTimeout)
	defer cancel()
	script := buildSecurityInteractiveWrite(service, account, data)
	cmd := exec.CommandContext(cctx, "security", "-i")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := stderr.String()
		if isDarwinKeychainUnavailable(errText, cctx) {
			return fmt.Errorf("%w: %s", ErrKeychainUnavailable, redactSecretString(strings.TrimSpace(errText), string(data), hex.EncodeToString(data)))
		}
		return redactKeychainError("write", err, errText, string(data), hex.EncodeToString(data))
	}
	return nil
}

func (k *darwinKeychain) Delete(ctx context.Context, service, account string) error {
	cctx, cancel := context.WithTimeout(ctx, darwinKeychainTimeout)
	defer cancel()
	args := []string{"delete-generic-password", "-s", service}
	if account != "" {
		args = append(args, "-a", account)
	}
	cmd := exec.CommandContext(cctx, "security", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := stderr.String()
		if strings.Contains(errText, "could not be found") {
			return nil
		}
		if isDarwinKeychainUnavailable(errText, cctx) {
			return fmt.Errorf("%w: %s", ErrKeychainUnavailable, strings.TrimSpace(errText))
		}
		return redactKeychainError("delete", err, errText)
	}
	return nil
}
