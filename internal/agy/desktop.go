package agy

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// DesktopStatus describes detected running Antigravity Desktop or Hub processes.
type DesktopStatus struct {
	DesktopRunning bool
	HubRunning     bool
	PIDs           []int
}

// DesktopDetector checks whether Antigravity Desktop or `agy --hub` is running.
type DesktopDetector interface {
	Detect(ctx context.Context) DesktopStatus
}

type osDesktopDetector struct{}

func (osDesktopDetector) Detect(ctx context.Context) DesktopStatus {
	selfPID := os.Getpid()
	switch runtime.GOOS {
	case "linux":
		return detectLinuxProc(selfPID)
	case "darwin":
		return detectDarwinPS(ctx, selfPID)
	case "windows":
		return detectWindowsTasklist(ctx)
	default:
		return DesktopStatus{}
	}
}

func detectLinuxProc(selfPID int) DesktopStatus {
	var st DesktopStatus
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return st
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == selfPID {
			continue
		}
		raw, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err != nil || len(raw) == 0 {
			continue
		}
		cmd := strings.ReplaceAll(string(raw), "\x00", " ")
		classifyProcessLine(cmd, pid, &st)
	}
	return st
}

func detectDarwinPS(ctx context.Context, selfPID int) DesktopStatus {
	var st DesktopStatus
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "ps", "-axo", "pid=,args=").Output()
	if err != nil {
		return st
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, " ", 2)
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(fields[0]))
		if err != nil || pid == selfPID {
			continue
		}
		classifyProcessLine(fields[1], pid, &st)
	}
	return st
}

func detectWindowsTasklist(ctx context.Context) DesktopStatus {
	var st DesktopStatus
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "tasklist", "/FO", "CSV", "/NH").Output()
	if err != nil {
		return st
	}
	for _, line := range bytes.Split(out, []byte("\n")) {
		lower := strings.ToLower(string(line))
		if strings.Contains(lower, "antigravity.exe") {
			st.DesktopRunning = true
		}
	}
	return st
}

func classifyProcessLine(cmd string, pid int, st *DesktopStatus) {
	lower := strings.ToLower(cmd)
	if strings.Contains(lower, "cliswap") {
		return
	}
	if strings.Contains(lower, "antigravity.app/contents/macos/antigravity") ||
		(strings.Contains(lower, "antigravity") && strings.Contains(lower, "electron")) {
		st.DesktopRunning = true
		st.PIDs = append(st.PIDs, pid)
		return
	}
	if strings.Contains(lower, "agy") && strings.Contains(lower, "--hub") {
		st.HubRunning = true
		st.PIDs = append(st.PIDs, pid)
	}
}
