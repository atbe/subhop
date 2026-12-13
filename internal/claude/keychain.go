package claude

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
)

// ErrKeychainUnavailable indicates the OS keychain cannot be reached or is locked
// in the current session (for example macOS SSH with errSecInteractionNotAllowed).
var ErrKeychainUnavailable = errors.New("OS keychain unavailable or locked")

// Keychain abstracts OS keychain storage for Claude Code credentials (macOS Login Keychain).
type Keychain interface {
	Available() bool
	Read(ctx context.Context, service, account string) ([]byte, bool, error)
	Write(ctx context.Context, service, account string, data []byte) error
	Delete(ctx context.Context, service, account string) error
}

// buildSecurityInteractiveWrite constructs the stdin command for `security -i`
// using hex encoding (-X) so raw credentials never appear in argv and require no
// shell quoting or newline escaping.
func buildSecurityInteractiveWrite(service, account string, data []byte) string {
	hexPayload := hex.EncodeToString(data)
	var b strings.Builder
	b.WriteString("add-generic-password -U -s ")
	b.WriteString(quoteSecurityArg(service))
	if account != "" {
		b.WriteString(" -a ")
		b.WriteString(quoteSecurityArg(account))
	}
	b.WriteString(" -X ")
	b.WriteString(hexPayload)
	b.WriteByte('\n')
	return b.String()
}

func quoteSecurityArg(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}

// decodeKeychainOutput normalizes stdout from `security find-generic-password -w`.
// macOS returns raw UTF-8 when printable or hex-encoded bytes when binary/non-ASCII.
func decodeKeychainOutput(raw []byte) []byte {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "sk-ant-") {
		return []byte(trimmed)
	}
	if len(trimmed)%2 == 0 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) > 0 {
			return decoded
		}
	}
	return []byte(trimmed)
}
