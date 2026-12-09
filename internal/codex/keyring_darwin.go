//go:build darwin

package codex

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

func (k *darwinKeyring) Get(ctx context.Context, service, account string) ([]byte, error) {
	if !k.Available() {
		return nil, ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "find-generic-password", "-s", service, "-a", account, "-w")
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
	// macOS security -w may hex-encode values containing newlines or non-ASCII bytes.
	if decoded, ok := decodeHexIfJSON(out); ok {
		return decoded, nil
	}
	return out, nil
}

func decodeHexIfJSON(raw []byte) ([]byte, bool) {
	if len(raw) == 0 || raw[0] == '{' || len(raw)%2 != 0 {
		return nil, false
	}
	dst := make([]byte, hex.DecodedLen(len(raw)))
	n, err := hex.Decode(dst, raw)
	if err != nil {
		return nil, false
	}
	trimmed := bytes.TrimSpace(dst[:n])
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return trimmed, true
	}
	return nil, false
}

func quoteSecurityArg(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

// Apple's `security -i` interactive mode uses a 4096-byte line buffer (MAXLINE).
// Reject hex-encoded commands that would exceed this cap before invoking security
// so credentials are never silently truncated.
const maxDarwinInteractiveLineBytes = 4000

func (k *darwinKeyring) Set(ctx context.Context, service, account string, payload []byte) error {
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	hexVal := hex.EncodeToString(payload)
	script := fmt.Sprintf("add-generic-password -U -s %s -a %s -X %s\n",
		quoteSecurityArg(service),
		quoteSecurityArg(account),
		hexVal,
	)
	if len(script) >= maxDarwinInteractiveLineBytes {
		return fmt.Errorf("%w: codex keyring payload (%d bytes) exceeds macOS security -i line buffer; use cli_auth_credentials_store = \"file\"", ErrKeyringUnavailable, len(payload))
	}

	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// Pass secret strictly via `security -i` stdin using hex (-X) so secrets never appear in argv.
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
	// Verify read-back because `security -i` may exit 0 even if an inner command failed.
	got, err := k.Get(ctx, service, account)
	if err != nil {
		return fmt.Errorf("macos keychain write verification failed: %w", err)
	}
	if !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(payload)) {
		return errors.New("macos keychain write verification failed: stored bytes do not match")
	}
	return nil
}

func (k *darwinKeyring) Delete(ctx context.Context, service, account string) error {
	if !k.Available() {
		return ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, k.bin, "delete-generic-password", "-s", service, "-a", account)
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
