package autofailover

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/atbe/subhop/internal/config"
)

// LoadState reads State from path, returning an empty initialized State if missing.
func LoadState(path string) (State, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return NewState(), nil
		}
		return State{}, fmt.Errorf("read auto state: %w", err)
	}
	st := NewState()
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, fmt.Errorf("parse auto state: %w", err)
	}
	if st.SchemaVersion <= 0 {
		st.SchemaVersion = CurrentStateSchema
	}
	if st.Providers == nil {
		st.Providers = make(map[string]ProviderState)
	}
	if len(st.History) > MaxHistoryEntries {
		st.History = st.History[len(st.History)-MaxHistoryEntries:]
	}
	return st, nil
}

// SaveState atomically persists State to path with 0600 permissions and symlink protection.
func SaveState(path string, st State) error {
	if st.SchemaVersion <= 0 {
		st.SchemaVersion = CurrentStateSchema
	}
	if st.Providers == nil {
		st.Providers = make(map[string]ProviderState)
	}
	if len(st.History) > MaxHistoryEntries {
		st.History = st.History[len(st.History)-MaxHistoryEntries:]
	}
	if err := config.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("ensure auto state dir: %w", err)
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("auto state path %s is not a regular file", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat auto state path: %w", err)
	}

	encoded, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("encode auto state: %w", err)
	}
	encoded = append(encoded, '\n')

	tmp, err := os.CreateTemp(filepath.Dir(path), ".auto-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp auto state: %w", err)
	}
	tmpPath := tmp.Name()
	success := false
	defer func() {
		if !success {
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(config.PrivateFileMode()); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("chmod temp auto state: %w", err)
		}
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp auto state: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp auto state: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp auto state: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename auto state: %w", err)
	}
	success = true
	return nil
}
