//go:build !darwin && !linux && !windows

package codex

import "context"

type noopKeyring struct{}

func newPlatformKeyring() Keyring { return &noopKeyring{} }

func (k *noopKeyring) Available() bool { return false }

func (k *noopKeyring) Get(context.Context, string, string) ([]byte, error) {
	return nil, ErrKeyringUnavailable
}

func (k *noopKeyring) Set(context.Context, string, string, []byte) error {
	return ErrKeyringUnavailable
}

func (k *noopKeyring) Delete(context.Context, string, string) error {
	return ErrKeyringUnavailable
}
