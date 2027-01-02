//go:build darwin

package mux

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// inspectPaneProcessForProvider resolves the running interactive provider argv on macOS via ps (args only, never env),
// detects subhop-managed sessions and confirmed non-target foreground processes.
func inspectPaneProcessForProvider(ctx context.Context, _ string, pane Pane, prov string) (ProcInfo, error) {
	if err := ctx.Err(); err != nil {
		return ProcInfo{}, err
	}
	isTargetArgv := IsInteractiveAgyArgv
	switch normalizeMuxProvider(prov) {
	case "codex":
		isTargetArgv = IsInteractiveCodexArgv
	case "grok":
		isTargetArgv = IsInteractiveGrokArgv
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
		argv []string
	}
	var rows []procRow
	byPID := make(map[int]procRow)
	for _, line := range strings.Split(stdout.String(), "\n") {
		pid, ppid, tty, argsStr, ok := parseDarwinPSLine(line)
		if !ok {
			continue
		}
		r := procRow{pid: pid, ppid: ppid, tty: tty, argv: splitDarwinArgs(argsStr)}
		rows = append(rows, r)
		byPID[pid] = r
	}

	isManagedParent := func(pid int) bool {
		r, ok := byPID[pid]
		if !ok || r.ppid <= 1 {
			return false
		}
		parent, ok := byPID[r.ppid]
		if !ok || len(parent.argv) < 2 {
			return false
		}
		base := strings.ToLower(filepath.Base(parent.argv[0]))
		return (base == "subhop" || base == "subhop.exe") && parent.argv[1] == "run"
	}

	// Fast path when multiplexer reported a concrete foreground PID.
	if pane.ForegroundPID > 0 {
		if r, ok := byPID[pane.ForegroundPID]; ok && len(r.argv) > 0 {
			if isTargetArgv(r.argv) {
				return ProcInfo{PID: r.pid, Argv: r.argv, ManagedByRun: isManagedParent(r.pid)}, nil
			}
			// Walk pane ancestors in case the target CLI is currently running a tool subprocess.
			cur := r.ppid
			for depth := 0; depth < 16 && cur > 1; depth++ {
				if pane.PID > 0 && cur == pane.PID {
					break
				}
				anc, exists := byPID[cur]
				if !exists {
					break
				}
				if isTargetArgv(anc.argv) {
					return ProcInfo{PID: anc.pid, Argv: anc.argv, ManagedByRun: isManagedParent(anc.pid)}, nil
				}
				if anc.ppid == cur {
					break
				}
				cur = anc.ppid
			}
			return ProcInfo{ConfirmedNonA: true}, nil
		}
	}

	if pane.PID <= 0 && strings.TrimSpace(pane.TTY) == "" {
		return ProcInfo{}, nil
	}

	wantTTY := strings.TrimPrefix(strings.TrimSpace(pane.TTY), "/dev/")
	isDesc := func(pid, anc int) bool {
		cur := pid
		for depth := 0; depth < 32 && cur > 1; depth++ {
			if cur == anc {
				return true
			}
			r, ok := byPID[cur]
			if !ok || r.ppid <= 0 || r.ppid == cur {
				break
			}
			cur = r.ppid
		}
		return false
	}

	paneHasAnyNonShellChild := false
	for _, r := range rows {
		matchesPane := (pane.PID > 0 && isDesc(r.pid, pane.PID)) || (wantTTY != "" && r.tty == wantTTY)
		if !matchesPane {
			continue
		}
		if isTargetArgv(r.argv) {
			return ProcInfo{PID: r.pid, Argv: r.argv, ManagedByRun: isManagedParent(r.pid)}, nil
		}
		if r.pid != pane.PID && len(r.argv) > 0 {
			paneHasAnyNonShellChild = true
		}
	}
	if paneHasAnyNonShellChild {
		return ProcInfo{ConfirmedNonA: true}, nil
	}
	return ProcInfo{}, nil
}

func isSelfDescendantOf(ancestorPID int) bool {
	if ancestorPID <= 0 {
		return false
	}
	cur := os.Getpid()
	for depth := 0; depth < 32 && cur > 1; depth++ {
		if cur == ancestorPID {
			return true
		}
		out, err := exec.Command("ps", "-o", "ppid=", "-p", strconv.Itoa(cur)).Output()
		if err != nil {
			return false
		}
		next, err := strconv.Atoi(strings.TrimSpace(string(out)))
		if err != nil || next <= 0 || next == cur {
			return false
		}
		cur = next
	}
	return false
}

// parseDarwinPSLine extracts (pid, ppid, tty, args) cleanly without matching
// substrings of tty inside pid or ppid.
func parseDarwinPSLine(line string) (int, int, string, string, bool) {
	s := strings.TrimSpace(line)
	if s == "" {
		return 0, 0, "", "", false
	}
	takeToken := func(in string) (string, string, bool) {
		in = strings.TrimLeft(in, " \t")
		if in == "" {
			return "", "", false
		}
		idx := strings.IndexAny(in, " \t")
		if idx < 0 {
			return in, "", true
		}
		return in[:idx], in[idx:], true
	}
	pidStr, rest, ok := takeToken(s)
	if !ok {
		return 0, 0, "", "", false
	}
	ppidStr, rest, ok := takeToken(rest)
	if !ok {
		return 0, 0, "", "", false
	}
	tty, rest, ok := takeToken(rest)
	if !ok {
		return 0, 0, "", "", false
	}
	argsStr := strings.TrimLeft(rest, " \t")
	if argsStr == "" {
		return 0, 0, "", "", false
	}
	pid, err1 := strconv.Atoi(pidStr)
	ppid, err2 := strconv.Atoi(ppidStr)
	if err1 != nil || err2 != nil {
		return 0, 0, "", "", false
	}
	return pid, ppid, tty, argsStr, true
}

// splitDarwinArgs splits macOS ps args output while reassembling space-bearing
// values passed to path/settings flags (e.g. --add-dir /Users/me/My Project) up
// to the next flag token so paths with spaces are not corrupted. Single-token
// enum/identifier flags (--model, --effort, --mode, --sandbox, etc.) and prompt
// flags (-i, -p, --prompt-interactive, --print) are never merged so unquoted ps
// prompt text cannot swallow flags or mimic a bounded argv element.
func splitDarwinArgs(s string) []string {
	tokens := strings.Fields(s)
	if len(tokens) <= 1 {
		return tokens
	}
	valueFlagWithSpacePath := map[string]bool{
		"--add-dir":    true,
		"--cd":         true,
		"--cwd":        true,
		"-C":           true,
		"--log-file":   true,
		"--plugin-dir": true,
		"--debug-file": true,
		"--settings":   true,
		"--mcp-config": true,
	}
	out := make([]string, 0, len(tokens))
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		out = append(out, tok)
		if valueFlagWithSpacePath[tok] && i+1 < len(tokens) && !strings.HasPrefix(tokens[i+1], "-") {
			var parts []string
			j := i + 1
			for j < len(tokens) && !strings.HasPrefix(tokens[j], "-") {
				if j > i+1 && (strings.EqualFold(tokens[j], "resume") || strings.EqualFold(tokens[j], "fork")) &&
					j+1 < len(tokens) && (IsValidUUID(tokens[j+1]) || strings.HasPrefix(tokens[j+1], "-")) {
					break
				}
				parts = append(parts, tokens[j])
				j++
			}
			out = append(out, strings.Join(parts, " "))
			i = j - 1
		}
	}
	return out
}
