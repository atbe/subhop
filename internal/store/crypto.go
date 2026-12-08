package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/atbe/cliswap/internal/lock"
)

const (
	encPrefix  = "cliswap-enc:v1:"
	aesKeySize = 32
)

var (
	// ErrMissingEncryptionKey is returned when encrypted snapshots exist without encryption.key.
	ErrMissingEncryptionKey = errors.New("encrypted vault snapshots exist but encryption.key is missing")
	// ErrPlaintextRejected is returned when reading unencrypted snapshots while encryption is enforced.
	ErrPlaintextRejected = errors.New("plaintext snapshot rejected while vault encryption is enabled")
)

func encryptPayload(key, plaintext []byte) ([]byte, error) {
	if len(key) != aesKeySize {
		return nil, fmt.Errorf("invalid encryption key length: %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}
	sealed := gcm.Seal(nonce, nonce, plaintext, []byte(encPrefix))
	encoded := base64.StdEncoding.EncodeToString(sealed)
	return []byte(encPrefix + encoded), nil
}

func decryptPayload(key, raw []byte, allowPlaintext bool) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if !bytes.HasPrefix(trimmed, []byte(encPrefix)) {
		if allowPlaintext {
			return raw, nil
		}
		return nil, ErrPlaintextRejected
	}
	if len(key) != aesKeySize {
		return nil, ErrMissingEncryptionKey
	}
	encoded := bytes.TrimPrefix(trimmed, []byte(encPrefix))
	sealed, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil {
		return nil, fmt.Errorf("decode encrypted payload: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("new aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("new gcm: %w", err)
	}
	if len(sealed) < gcm.NonceSize()+gcm.Overhead() {
		return nil, errors.New("encrypted payload truncated")
	}
	nonce := sealed[:gcm.NonceSize()]
	ciphertext := sealed[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, []byte(encPrefix))
	if err != nil {
		return nil, fmt.Errorf("decrypt vault payload: %w", err)
	}
	return plaintext, nil
}

func loadOrCreateVaultKey(keyPath string, hasEncryptedFiles bool) ([]byte, error) {
	raw, err := ReadFileNoFollow(keyPath, 256)
	if err == nil {
		return parseVaultKey(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read encryption key: %w", err)
	}
	if hasEncryptedFiles {
		return nil, ErrMissingEncryptionKey
	}

	lockPath := filepath.Join(filepath.Dir(keyPath), ".encryption.key.lock")
	h, err := lock.AcquireFile(context.Background(), lockPath, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("lock encryption key creation: %w", err)
	}
	defer func() { _ = h.Unlock() }()

	// Re-check under lock in case another process created the key first.
	if raw2, err2 := ReadFileNoFollow(keyPath, 256); err2 == nil {
		return parseVaultKey(raw2)
	}
	key := make([]byte, aesKeySize)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate encryption key: %w", err)
	}
	encoded := []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	if err := WriteFileAtomic(keyPath, encoded, 0o600); err != nil {
		return nil, fmt.Errorf("write encryption key: %w", err)
	}
	return key, nil
}

func parseVaultKey(raw []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == aesKeySize {
		return trimmed, nil
	}
	decoded, err := base64.StdEncoding.DecodeString(string(trimmed))
	if err != nil || len(decoded) != aesKeySize {
		return nil, errors.New("invalid encryption.key format")
	}
	return decoded, nil
}
