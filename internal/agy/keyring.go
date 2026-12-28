package agy

import (
	"context"
	"errors"
	"strings"
)

const (
	KeyringService     = "gemini"
	KeyringUser        = "antigravity"
	KeyringUserUnified = "antigravity-unified"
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

// SlottedKeyring extends Keyring with per-slot user operations for Antigravity
// CLI v1.6+ unified storage ("antigravity" vs "antigravity-unified").
type SlottedKeyring interface {
	Keyring
	GetUser(ctx context.Context, user string) ([]byte, error)
	SetUser(ctx context.Context, user string, payload []byte) error
	DeleteUser(ctx context.Context, user string) error
}

func normalizeKeyringUser(user string) string {
	user = strings.TrimSpace(user)
	if user == "" {
		return KeyringUser
	}
	return user
}

func keyringUserForUnified(unified bool) string {
	if unified {
		return KeyringUserUnified
	}
	return KeyringUser
}

func keyringGetUser(ctx context.Context, kr Keyring, user string) ([]byte, error) {
	if kr == nil {
		return nil, ErrKeyringUnavailable
	}
	user = normalizeKeyringUser(user)
	if sk, ok := kr.(SlottedKeyring); ok {
		return sk.GetUser(ctx, user)
	}
	if user != KeyringUser {
		return nil, ErrKeyringNotFound
	}
	return kr.Get(ctx)
}

func keyringSetUser(ctx context.Context, kr Keyring, user string, payload []byte) error {
	if kr == nil {
		return ErrKeyringUnavailable
	}
	user = normalizeKeyringUser(user)
	if sk, ok := kr.(SlottedKeyring); ok {
		return sk.SetUser(ctx, user, payload)
	}
	return kr.Set(ctx, payload)
}

func keyringDeleteUser(ctx context.Context, kr Keyring, user string) error {
	if kr == nil {
		return ErrKeyringUnavailable
	}
	user = normalizeKeyringUser(user)
	if sk, ok := kr.(SlottedKeyring); ok {
		return sk.DeleteUser(ctx, user)
	}
	if user != KeyringUser {
		return nil
	}
	return kr.Delete(ctx)
}
