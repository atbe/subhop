//go:build linux

package autofailover

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func systemdUnitPaths(homeDir string) (servicePath, timerPath string) {
	dir := filepath.Join(homeDir, ".config", "systemd", "user")
	return filepath.Join(dir, SystemdServiceName), filepath.Join(dir, SystemdTimerName)
}

// InstallService installs and enables the systemd --user timer for subhop auto tick.
func InstallService(ctx context.Context, raw ServiceConfig) (ServiceStatus, error) {
	cfg, err := raw.normalized()
	if err != nil {
		return ServiceStatus{}, err
	}
	if strings.TrimSpace(cfg.BinaryPath) == "" {
		return ServiceStatus{}, errors.New("subhop binary path is required to install service")
	}
	svcPath, tmrPath := systemdUnitPaths(cfg.HomeDir)
	if err := writeUnitFileAtomic(svcPath, RenderSystemdService(cfg)); err != nil {
		return ServiceStatus{}, fmt.Errorf("write %s: %w", svcPath, err)
	}
	if err := writeUnitFileAtomic(tmrPath, RenderSystemdTimer(cfg)); err != nil {
		return ServiceStatus{}, fmt.Errorf("write %s: %w", tmrPath, err)
	}
	if out, err := cfg.RunCmd(ctx, "systemctl", "--user", "daemon-reload"); err != nil {
		return ServiceStatus{}, fmt.Errorf("systemctl --user daemon-reload: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	if out, err := cfg.RunCmd(ctx, "systemctl", "--user", "enable", "--now", SystemdTimerName); err != nil {
		return ServiceStatus{}, fmt.Errorf("systemctl --user enable --now %s: %w (%s)", SystemdTimerName, err, strings.TrimSpace(string(out)))
	}
	return ServiceStatus{
		Supported:   true,
		Manager:     "systemd-user",
		Installed:   true,
		Active:      true,
		UnitPaths:   []string{svcPath, tmrPath},
		IntervalSec: int(cfg.Interval.Seconds()),
		Detail:      "systemd user timer enabled and running",
	}, nil
}

// UninstallService stops, disables, and removes the systemd --user timer and service files.
func UninstallService(ctx context.Context, raw ServiceConfig) (ServiceStatus, error) {
	cfg, err := raw.normalized()
	if err != nil {
		return ServiceStatus{}, err
	}
	svcPath, tmrPath := systemdUnitPaths(cfg.HomeDir)
	_, _ = cfg.RunCmd(ctx, "systemctl", "--user", "disable", "--now", SystemdTimerName)
	for _, p := range []string{tmrPath, svcPath} {
		if rerr := os.Remove(p); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return ServiceStatus{}, fmt.Errorf("remove %s: %w", p, rerr)
		}
	}
	_, _ = cfg.RunCmd(ctx, "systemctl", "--user", "daemon-reload")
	return ServiceStatus{
		Supported: true,
		Manager:   "systemd-user",
		Installed: false,
		Active:    false,
		UnitPaths: []string{svcPath, tmrPath},
		Detail:    "systemd user timer removed",
	}, nil
}

// PauseService stops and disables an installed systemd --user timer without deleting its unit files.
func PauseService(ctx context.Context, raw ServiceConfig) (ServiceStatus, error) {
	cfg, err := raw.normalized()
	if err != nil {
		return ServiceStatus{}, err
	}
	st, err := QueryService(ctx, cfg)
	if err != nil || !st.Installed {
		return st, err
	}
	if out, err := cfg.RunCmd(ctx, "systemctl", "--user", "disable", "--now", SystemdTimerName); err != nil {
		return st, fmt.Errorf("systemctl --user disable --now %s: %w (%s)", SystemdTimerName, err, strings.TrimSpace(string(out)))
	}
	st.Active = false
	st.Detail = "systemd user timer paused"
	return st, nil
}

// ResumeService enables and starts an installed systemd --user timer.
func ResumeService(ctx context.Context, raw ServiceConfig) (ServiceStatus, error) {
	cfg, err := raw.normalized()
	if err != nil {
		return ServiceStatus{}, err
	}
	st, err := QueryService(ctx, cfg)
	if err != nil || !st.Installed {
		return st, err
	}
	if out, err := cfg.RunCmd(ctx, "systemctl", "--user", "enable", "--now", SystemdTimerName); err != nil {
		return st, fmt.Errorf("systemctl --user enable --now %s: %w (%s)", SystemdTimerName, err, strings.TrimSpace(string(out)))
	}
	st.Active = true
	st.Detail = "systemd user timer enabled and running"
	return st, nil
}

// QueryService inspects whether the systemd --user timer is installed and active.
func QueryService(ctx context.Context, raw ServiceConfig) (ServiceStatus, error) {
	cfg, err := raw.normalized()
	if err != nil {
		return ServiceStatus{}, err
	}
	svcPath, tmrPath := systemdUnitPaths(cfg.HomeDir)
	_, svcErr := os.Stat(svcPath)
	_, tmrErr := os.Stat(tmrPath)
	installed := svcErr == nil && tmrErr == nil
	st := ServiceStatus{
		Supported: true,
		Manager:   "systemd-user",
		Installed: installed,
		UnitPaths: []string{svcPath, tmrPath},
	}
	if !installed {
		st.Detail = "not installed (run 'subhop auto install')"
		return st, nil
	}
	out, qerr := cfg.RunCmd(ctx, "systemctl", "--user", "is-active", SystemdTimerName)
	stateText := strings.TrimSpace(string(out))
	if qerr == nil && stateText == "active" {
		st.Active = true
		st.Detail = "active"
	} else if stateText != "" {
		st.Detail = stateText
	} else {
		st.Detail = "inactive"
	}
	return st, nil
}
