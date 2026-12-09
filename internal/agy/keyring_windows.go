//go:build windows

package agy

import (
	"context"
	"errors"
	"fmt"
	"syscall"
	"unsafe"
)

const (
	credTypeGeneric          = 1
	credPersistLocalMachine  = 2
	winErrElementNotFound    = 1168
	winErrNoSuchLogonSession = 1312
)

type winCredential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

var (
	modAdvapi32    = syscall.NewLazyDLL("advapi32.dll")
	procCredReadW  = modAdvapi32.NewProc("CredReadW")
	procCredWriteW = modAdvapi32.NewProc("CredWriteW")
	procCredDelW   = modAdvapi32.NewProc("CredDeleteW")
	procCredFree   = modAdvapi32.NewProc("CredFree")
)

type windowsKeyring struct{}

func newPlatformKeyring() Keyring { return &windowsKeyring{} }

func (k *windowsKeyring) Available() bool { return true }
func (k *windowsKeyring) IsCompact() bool { return true }

func winTargetName() string {
	return KeyringService + ":" + KeyringUser
}

func (k *windowsKeyring) Get(_ context.Context) ([]byte, error) {
	target, err := syscall.UTF16PtrFromString(winTargetName())
	if err != nil {
		return nil, err
	}
	var credPtr *winCredential
	r1, _, e1 := procCredReadW.Call(
		uintptr(unsafe.Pointer(target)),
		credTypeGeneric,
		0,
		uintptr(unsafe.Pointer(&credPtr)),
	)
	if r1 == 0 {
		if errors.Is(e1, syscall.Errno(winErrElementNotFound)) {
			return nil, ErrKeyringNotFound
		}
		if errors.Is(e1, syscall.Errno(winErrNoSuchLogonSession)) {
			return nil, ErrKeyringUnavailable
		}
		return nil, fmt.Errorf("wincred read failed: %w", e1)
	}
	defer func() { _, _, _ = procCredFree.Call(uintptr(unsafe.Pointer(credPtr))) }()
	if credPtr == nil || credPtr.CredentialBlobSize == 0 || credPtr.CredentialBlob == nil {
		return nil, ErrKeyringNotFound
	}
	src := unsafe.Slice(credPtr.CredentialBlob, credPtr.CredentialBlobSize)
	out := make([]byte, len(src))
	copy(out, src)
	return out, nil
}

func (k *windowsKeyring) Set(_ context.Context, payload []byte) error {
	if len(payload) > WinCredMaxBytes {
		return fmt.Errorf("%w: %d bytes > %d", ErrWinCredTooLarge, len(payload), WinCredMaxBytes)
	}
	target, err := syscall.UTF16PtrFromString(winTargetName())
	if err != nil {
		return err
	}
	user, err := syscall.UTF16PtrFromString(KeyringUser)
	if err != nil {
		return err
	}
	var blobPtr *byte
	if len(payload) > 0 {
		blobPtr = &payload[0]
	}
	cred := winCredential{
		Type:               credTypeGeneric,
		TargetName:         target,
		CredentialBlobSize: uint32(len(payload)),
		CredentialBlob:     blobPtr,
		Persist:            credPersistLocalMachine,
		UserName:           user,
	}
	r1, _, e1 := procCredWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
	if r1 == 0 {
		if errors.Is(e1, syscall.Errno(winErrNoSuchLogonSession)) {
			return ErrKeyringUnavailable
		}
		return fmt.Errorf("wincred write failed: %w", e1)
	}
	return nil
}

func (k *windowsKeyring) Delete(_ context.Context) error {
	target, err := syscall.UTF16PtrFromString(winTargetName())
	if err != nil {
		return err
	}
	r1, _, e1 := procCredDelW.Call(uintptr(unsafe.Pointer(target)), credTypeGeneric, 0)
	if r1 == 0 && !errors.Is(e1, syscall.Errno(winErrElementNotFound)) {
		if errors.Is(e1, syscall.Errno(winErrNoSuchLogonSession)) {
			return ErrKeyringUnavailable
		}
		return fmt.Errorf("wincred delete failed: %w", e1)
	}
	return nil
}
