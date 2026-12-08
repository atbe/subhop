package agy

import (
	"context"
	"errors"
)

const (
	KeyringService = "gemini"
	KeyringUser    = "antigravity"
)

var (
	// ErrKeyringNotFound indicates the OS keyring has no entry for gemini/antigravity.
	ErrKeyringNotFound = errors.New("agy keyring entry not found")
	// ErrKeyringUnavailable indicates the OS keyring cannot be reached in this session.
	ErrKeyringUnavailable = errors.New("OS keyring unavailable")
)

// Keyring abstracts platform OS secret storage for Antigravity credentials.
type Keyring interface {
	Available() bool
	IsCompact() bool // true on Windows CredMan (2560B cap, strips id_token)
	Get(ctx context.Context) ([]byte, error)
	Set(ctx context.Context, payload []byte) error
	Delete(ctx context.Context) error
}
