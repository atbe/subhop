package autofailover

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	SystemdServiceName = "subhop-auto.service"
	SystemdTimerName   = "subhop-auto.timer"
	LaunchdLabel       = "dev.atbe.subhop.auto"
)

// CmdRunner executes a host service-manager command (systemctl or launchctl).
type CmdRunner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ServiceConfig configures user-level background daemon installation and queries.
type ServiceConfig struct {
	BinaryPath string
	SubhopHome string
	HomeDir    string
	DataDir    string
	PathEnv    string
	Interval   time.Duration
	UID        int
	RunCmd     CmdRunner
}

// ServiceStatus describes the current state of the OS background scheduler.
type ServiceStatus struct {
	Supported   bool     `json:"supported"`
	Manager     string   `json:"manager"`
	Installed   bool     `json:"installed"`
	Active      bool     `json:"active"`
	UnitPaths   []string `json:"unit_paths,omitempty"`
	IntervalSec int      `json:"interval_sec,omitempty"`
	Detail      string   `json:"detail,omitempty"`
}

func (c ServiceConfig) normalized() (ServiceConfig, error) {
	out := c
	if out.HomeDir == "" {
		h, err := os.UserHomeDir()
		if err != nil || strings.TrimSpace(h) == "" {
			return ServiceConfig{}, errors.New("cannot determine user home directory")
		}
		out.HomeDir = h
	}
	out.HomeDir = filepath.Clean(out.HomeDir)
	if out.Interval < MinInterval {
		out.Interval = DefaultInterval
	}
	if out.RunCmd == nil {
		out.RunCmd = defaultRunCmd
	}
	if out.PathEnv == "" {
		out.PathEnv = os.Getenv("PATH")
	}
	if out.UID <= 0 && runtime.GOOS != "windows" {
		out.UID = os.Getuid()
	}
	return out, nil
}

func defaultRunCmd(ctx context.Context, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	return cmd.CombinedOutput()
}

// RenderSystemdService renders the user-level systemd oneshot unit for subhop auto tick.
func RenderSystemdService(cfg ServiceConfig) string {
	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=subhop automatic subscription failover check\n")
	b.WriteString("After=network-online.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=oneshot\n")
	if strings.TrimSpace(cfg.PathEnv) != "" {
		b.WriteString("Environment=" + systemdQuote("PATH="+cfg.PathEnv) + "\n")
	}
	if strings.TrimSpace(cfg.SubhopHome) != "" {
		b.WriteString("Environment=" + systemdQuote("SUBHOP_HOME="+cfg.SubhopHome) + "\n")
	}
	b.WriteString("ExecStart=" + systemdQuote(cfg.BinaryPath) + " auto tick --daemon\n")
	return b.String()
}

// RenderSystemdTimer renders the user-level systemd timer unit for subhop auto tick.
func RenderSystemdTimer(cfg ServiceConfig) string {
	sec := int(cfg.Interval.Seconds())
	if sec < int(MinInterval.Seconds()) {
		sec = int(DefaultInterval.Seconds())
	}
	var b strings.Builder
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Periodic subhop automatic subscription failover check\n\n")
	b.WriteString("[Timer]\n")
	b.WriteString("OnBootSec=30s\n")
	fmt.Fprintf(&b, "OnUnitActiveSec=%ds\n", sec)
	b.WriteString("AccuracySec=5s\n")
	b.WriteString("Persistent=true\n")
	b.WriteString("Unit=" + SystemdServiceName + "\n\n")
	b.WriteString("[Install]\n")
	b.WriteString("WantedBy=timers.target\n")
	return b.String()
}

// RenderLaunchdPlist renders the macOS LaunchAgent plist for subhop auto tick.
func RenderLaunchdPlist(cfg ServiceConfig) string {
	sec := int(cfg.Interval.Seconds())
	if sec < int(MinInterval.Seconds()) {
		sec = int(DefaultInterval.Seconds())
	}
	logPath := ""
	if strings.TrimSpace(cfg.DataDir) != "" {
		logPath = filepath.Join(cfg.DataDir, "auto.log")
	}

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n")
	b.WriteString("<dict>\n")
	b.WriteString("  <key>Label</key>\n")
	b.WriteString("  <string>" + xmlEscape(LaunchdLabel) + "</string>\n")
	b.WriteString("  <key>ProgramArguments</key>\n")
	b.WriteString("  <array>\n")
	b.WriteString("    <string>" + xmlEscape(cfg.BinaryPath) + "</string>\n")
	b.WriteString("    <string>auto</string>\n")
	b.WriteString("    <string>tick</string>\n")
	b.WriteString("    <string>--daemon</string>\n")
	b.WriteString("  </array>\n")
	b.WriteString("  <key>StartInterval</key>\n")
	fmt.Fprintf(&b, "  <integer>%d</integer>\n", sec)
	b.WriteString("  <key>RunAtLoad</key>\n")
	b.WriteString("  <true/>\n")
	if strings.TrimSpace(cfg.PathEnv) != "" || strings.TrimSpace(cfg.SubhopHome) != "" {
		b.WriteString("  <key>EnvironmentVariables</key>\n")
		b.WriteString("  <dict>\n")
		if strings.TrimSpace(cfg.PathEnv) != "" {
			b.WriteString("    <key>PATH</key>\n")
			b.WriteString("    <string>" + xmlEscape(cfg.PathEnv) + "</string>\n")
		}
		if strings.TrimSpace(cfg.SubhopHome) != "" {
			b.WriteString("    <key>SUBHOP_HOME</key>\n")
			b.WriteString("    <string>" + xmlEscape(cfg.SubhopHome) + "</string>\n")
		}
		b.WriteString("  </dict>\n")
	}
	if logPath != "" {
		b.WriteString("  <key>StandardOutPath</key>\n")
		b.WriteString("  <string>" + xmlEscape(logPath) + "</string>\n")
		b.WriteString("  <key>StandardErrorPath</key>\n")
		b.WriteString("  <string>" + xmlEscape(logPath) + "</string>\n")
	}
	b.WriteString("</dict>\n")
	b.WriteString("</plist>\n")
	return b.String()
}

func systemdQuote(v string) string {
	escaped := strings.ReplaceAll(v, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	escaped = strings.ReplaceAll(escaped, "\n", " ")
	escaped = strings.ReplaceAll(escaped, "\r", " ")
	return `"` + escaped + `"`
}

func xmlEscape(v string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(v))
	return buf.String()
}

func writeUnitFileAtomic(path, content string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unit path %s is not a regular file", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".subhop-unit-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	ok = true
	return nil
}
