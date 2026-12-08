//go:build !darwin

package claude

import "context"

type noopKeychain struct{}

func newPlatformKeychain() Keychain {
	return noopKeychain{}
}

func (noopKeychain) Available() bool { return false }

func (noopKeychain) Read(context.Context, string, string) ([]byte, bool, error) {
	return nil, false, nil
}

func (noopKeychain) Write(context.Context, string, string, []byte) error {
	return nil
}

func (noopKeychain) Delete(context.Context, string, string) error {
	return nil
}
