package codex

import (
	"context"
	"errors"
)

var (
	// ErrKeyringNotFound indicates no OS keyring item exists for the requested Codex home.
	ErrKeyringNotFound = errors.New("codex keyring entry not found")
	// ErrKeyringUnavailable indicates the OS keyring cannot be reached in this session.
	ErrKeyringUnavailable = errors.New("OS keyring unavailable")
)

// Keyring abstracts platform OS secret storage for Codex CLI credentials.
type Keyring interface {
	Available() bool
	Get(ctx context.Context, service, account string) ([]byte, error)
	Set(ctx context.Context, service, account string, payload []byte) error
	Delete(ctx context.Context, service, account string) error
}
