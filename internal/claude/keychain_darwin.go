//go:build darwin

package claude

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
)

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
	cmd := exec.CommandContext(ctx, "security", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := stderr.String()
		if strings.Contains(errText, "could not be found") || strings.Contains(errText, "SecKeychainSearchCopyNext") {
			return nil, false, nil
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
	script := buildSecurityInteractiveWrite(service, account, data)
	cmd := exec.CommandContext(ctx, "security", "-i")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return redactKeychainError("write", err, stderr.String(), string(data), hex.EncodeToString(data))
	}
	return nil
}

func (k *darwinKeychain) Delete(ctx context.Context, service, account string) error {
	args := []string{"delete-generic-password", "-s", service}
	if account != "" {
		args = append(args, "-a", account)
	}
	cmd := exec.CommandContext(ctx, "security", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := stderr.String()
		if strings.Contains(errText, "could not be found") {
			return nil
		}
		return redactKeychainError("delete", err, errText)
	}
	return nil
}
