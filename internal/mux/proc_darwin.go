//go:build darwin

package mux

import (
	"bytes"
	"context"
	"os/exec"
	"strconv"
	"strings"
)

// inspectPaneProcess resolves the running interactive agy argv on macOS via ps (args only, never env).
func inspectPaneProcess(ctx context.Context, _ string, pane Pane) (ProcInfo, error) {
	if pane.ForegroundPID > 0 {
		if argv, ok := psArgsForPID(ctx, pane.ForegroundPID); ok && IsInteractiveAgyArgv(argv) {
			return ProcInfo{PID: pane.ForegroundPID, Argv: argv}, nil
		}
	}
	if pane.PID <= 0 && strings.TrimSpace(pane.TTY) == "" {
		return ProcInfo{}, nil
	}

	cmd := exec.CommandContext(ctx, "ps", "-ww", "-eo", "pid=,ppid=,tty=,args=")
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return ProcInfo{}, nil
	}

	type procRow struct {
		pid  int
		ppid int
		tty  string
		args string
	}
	var rows []procRow
	ppidMap := make(map[int]int)
	for _, line := range strings.Split(stdout.String(), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		pid, err1 := strconv.Atoi(fields[0])
		ppid, err2 := strconv.Atoi(fields[1])
		if err1 != nil || err2 != nil {
			continue
		}
		tty := fields[2]
		idx := strings.Index(line, tty)
		argsStr := ""
		if idx >= 0 {
			argsStr = strings.TrimSpace(line[idx+len(tty):])
		}
		rows = append(rows, procRow{pid: pid, ppid: ppid, tty: tty, args: argsStr})
		ppidMap[pid] = ppid
	}

	wantTTY := strings.TrimPrefix(strings.TrimSpace(pane.TTY), "/dev/")
	isDesc := func(pid, anc int) bool {
		cur := pid
		for depth := 0; depth < 32 && cur > 1; depth++ {
			if cur == anc {
				return true
			}
			next := ppidMap[cur]
			if next <= 0 || next == cur {
				break
			}
			cur = next
		}
		return false
	}

	for _, r := range rows {
		argv := splitDarwinArgs(r.args)
		if !IsInteractiveAgyArgv(argv) {
			continue
		}
		if pane.PID > 0 && isDesc(r.pid, pane.PID) {
			return ProcInfo{PID: r.pid, Argv: argv}, nil
		}
		if wantTTY != "" && r.tty == wantTTY {
			return ProcInfo{PID: r.pid, Argv: argv}, nil
		}
	}
	return ProcInfo{}, nil
}

func psArgsForPID(ctx context.Context, pid int) ([]string, bool) {
	cmd := exec.CommandContext(ctx, "ps", "-ww", "-o", "args=", "-p", strconv.Itoa(pid))
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	if err := cmd.Run(); err != nil {
		return nil, false
	}
	argv := splitDarwinArgs(strings.TrimSpace(stdout.String()))
	return argv, len(argv) > 0
}

func splitDarwinArgs(s string) []string {
	return strings.Fields(s)
}
