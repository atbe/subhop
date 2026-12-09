//go:build darwin

package autofailover

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func launchdPlistPath(homeDir string) string {
	return filepath.Join(homeDir, "Library", "LaunchAgents", LaunchdLabel+".plist")
}

func launchdDomain(uid int) string {
	return fmt.Sprintf("gui/%d", uid)
}

// InstallService writes and bootstraps the macOS LaunchAgent for subhop auto tick.
func InstallService(ctx context.Context, raw ServiceConfig) (ServiceStatus, error) {
	cfg, err := raw.normalized()
	if err != nil {
		return ServiceStatus{}, err
	}
	if strings.TrimSpace(cfg.BinaryPath) == "" {
		return ServiceStatus{}, errors.New("subhop binary path is required to install service")
	}
	plistPath := launchdPlistPath(cfg.HomeDir)
	if err := writeUnitFileAtomic(plistPath, RenderLaunchdPlist(cfg)); err != nil {
		return ServiceStatus{}, fmt.Errorf("write %s: %w", plistPath, err)
	}
	domain := launchdDomain(cfg.UID)
	_, _ = cfg.RunCmd(ctx, "launchctl", "bootout", domain, plistPath)
	if out, err := cfg.RunCmd(ctx, "launchctl", "bootstrap", domain, plistPath); err != nil {
		return ServiceStatus{}, fmt.Errorf("launchctl bootstrap: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return ServiceStatus{
		Supported:   true,
		Manager:     "launchd",
		Installed:   true,
		Active:      true,
		UnitPaths:   []string{plistPath},
		IntervalSec: int(cfg.Interval.Seconds()),
		Detail:      "launchd agent loaded",
	}, nil
}

// UninstallService unloads and removes the macOS LaunchAgent plist.
func UninstallService(ctx context.Context, raw ServiceConfig) (ServiceStatus, error) {
	cfg, err := raw.normalized()
	if err != nil {
		return ServiceStatus{}, err
	}
	plistPath := launchdPlistPath(cfg.HomeDir)
	domain := launchdDomain(cfg.UID)
	_, _ = cfg.RunCmd(ctx, "launchctl", "bootout", domain, plistPath)
	if rerr := os.Remove(plistPath); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return ServiceStatus{}, fmt.Errorf("remove %s: %w", plistPath, rerr)
	}
	return ServiceStatus{
		Supported: true,
		Manager:   "launchd",
		Installed: false,
		Active:    false,
		UnitPaths: []string{plistPath},
		Detail:    "launchd agent removed",
	}, nil
}

// PauseService unloads an installed LaunchAgent without deleting its plist.
func PauseService(ctx context.Context, raw ServiceConfig) (ServiceStatus, error) {
	cfg, err := raw.normalized()
	if err != nil {
		return ServiceStatus{}, err
	}
	st, err := QueryService(ctx, cfg)
	if err != nil || !st.Installed {
		return st, err
	}
	plistPath := launchdPlistPath(cfg.HomeDir)
	_, _ = cfg.RunCmd(ctx, "launchctl", "bootout", launchdDomain(cfg.UID), plistPath)
	st.Active = false
	st.Detail = "launchd agent unloaded"
	return st, nil
}

// ResumeService reloads an installed LaunchAgent plist.
func ResumeService(ctx context.Context, raw ServiceConfig) (ServiceStatus, error) {
	cfg, err := raw.normalized()
	if err != nil {
		return ServiceStatus{}, err
	}
	st, err := QueryService(ctx, cfg)
	if err != nil || !st.Installed {
		return st, err
	}
	plistPath := launchdPlistPath(cfg.HomeDir)
	domain := launchdDomain(cfg.UID)
	_, _ = cfg.RunCmd(ctx, "launchctl", "bootout", domain, plistPath)
	if out, err := cfg.RunCmd(ctx, "launchctl", "bootstrap", domain, plistPath); err != nil {
		return st, fmt.Errorf("launchctl bootstrap: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	st.Active = true
	st.Detail = "launchd agent loaded"
	return st, nil
}

// QueryService inspects whether the macOS LaunchAgent is installed and loaded.
func QueryService(ctx context.Context, raw ServiceConfig) (ServiceStatus, error) {
	cfg, err := raw.normalized()
	if err != nil {
		return ServiceStatus{}, err
	}
	plistPath := launchdPlistPath(cfg.HomeDir)
	_, err = os.Stat(plistPath)
	installed := err == nil
	st := ServiceStatus{
		Supported: true,
		Manager:   "launchd",
		Installed: installed,
		UnitPaths: []string{plistPath},
	}
	if !installed {
		st.Detail = "not installed (run 'subhop auto install')"
		return st, nil
	}
	target := fmt.Sprintf("%s/%s", launchdDomain(cfg.UID), LaunchdLabel)
	if _, lerr := cfg.RunCmd(ctx, "launchctl", "print", target); lerr == nil {
		st.Active = true
		st.Detail = "loaded"
	} else {
		st.Detail = "unloaded"
	}
	return st, nil
}
