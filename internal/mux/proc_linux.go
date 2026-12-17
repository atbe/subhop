//go:build linux

package mux

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// inspectPaneProcessForProvider inspects /proc on Linux to find the exact NUL-separated argv
// of the interactive provider process (agy or codex) running inside pane, plus whether it is
// managed by `subhop run`.
func inspectPaneProcessForProvider(ctx context.Context, muxName string, pane Pane, prov string) (ProcInfo, error) {
	if err := ctx.Err(); err != nil {
		return ProcInfo{}, err
	}
	var isTargetArgv func([]string) bool
	switch normalizeMuxProvider(prov) {
	case "codex":
		isTargetArgv = IsInteractiveCodexArgv
	case "claude":
		isTargetArgv = IsInteractiveClaudeArgv
	default:
		isTargetArgv = IsInteractiveAgyArgv
	}

	// Fast path: if the multiplexer already gave us a foreground PID running the target CLI, read it directly.
	if pane.ForegroundPID > 0 {
		if argv, ok := readProcCmdline(pane.ForegroundPID); ok {
			if isTargetArgv(argv) {
				return ProcInfo{
					PID:           pane.ForegroundPID,
					Argv:          argv,
					ManagedByRun:  isManagedSubhopRunProc(pane.ForegroundPID, prov),
					ConfirmedNonA: false,
				}, nil
			}
			// Check if an ancestor inside the same pane is the target CLI (e.g. running a tool subprocess).
			if pid, ancArgv, found := findTargetAncestor(pane.ForegroundPID, pane.PID, isTargetArgv); found {
				return ProcInfo{
					PID:          pid,
					Argv:         ancArgv,
					ManagedByRun: isManagedSubhopRunProc(pid, prov),
				}, nil
			}
			// Foreground process is readable locally and neither it nor its pane ancestors match.
			return ProcInfo{ConfirmedNonA: true}, nil
		}
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return ProcInfo{}, err
	}

	type candidate struct {
		pid  int
		ppid int
		argv []string
	}

	var matched []candidate
	for _, ent := range entries {
		if !ent.IsDir() {
			continue
		}
		pid, perr := strconv.Atoi(ent.Name())
		if perr != nil || pid <= 0 {
			continue
		}
		argv, ok := readProcCmdline(pid)
		if !ok || !isTargetArgv(argv) {
			continue
		}
		if !procMatchesPane(pid, muxName, pane) {
			continue
		}
		ppid := readProcPPID(pid)
		matched = append(matched, candidate{pid: pid, ppid: ppid, argv: argv})
	}

	if len(matched) == 0 {
		return ProcInfo{}, nil
	}
	if len(matched) == 1 {
		c := matched[0]
		return ProcInfo{PID: c.pid, Argv: c.argv, ManagedByRun: isManagedSubhopRunProc(c.pid, prov)}, nil
	}

	// Prefer the top-level interactive process whose parent is not also in matched.
	pidSet := make(map[int]bool, len(matched))
	for _, c := range matched {
		pidSet[c.pid] = true
	}
	best := matched[0]
	for _, c := range matched {
		if !pidSet[c.ppid] {
			best = c
			break
		}
	}
	return ProcInfo{PID: best.pid, Argv: best.argv, ManagedByRun: isManagedSubhopRunProc(best.pid, prov)}, nil
}

func findTargetAncestor(pid, stopAtPID int, isTargetArgv func([]string) bool) (int, []string, bool) {
	cur := readProcPPID(pid)
	for depth := 0; depth < 16 && cur > 1; depth++ {
		if stopAtPID > 0 && cur == stopAtPID {
			return 0, nil, false
		}
		if argv, ok := readProcCmdline(cur); ok && isTargetArgv(argv) {
			return cur, argv, true
		}
		next := readProcPPID(cur)
		if next <= 0 || next == cur {
			break
		}
		cur = next
	}
	return 0, nil, false
}

func isManagedSubhopRunProc(pid int, prov string) bool {
	switch normalizeMuxProvider(prov) {
	case "codex":
		if val, ok := readProcEnvVar(pid, "CODEX_HOME"); ok && strings.Contains(filepath.ToSlash(val), "sessions/codex/") {
			return true
		}
	case "claude":
		if val, ok := readProcEnvVar(pid, "CLAUDE_CONFIG_DIR"); ok && strings.Contains(filepath.ToSlash(val), "sessions/claude/") {
			return true
		}
	default:
		if val, ok := readProcEnvVar(pid, "HOME"); ok && strings.Contains(val, "agy-profiles") {
			if forced, fok := readProcEnvVar(pid, "AGY_CLI_FORCE_FILE_TOKEN_STORAGE"); fok && forced == "1" {
				return true
			}
		}
	}
	ppid := readProcPPID(pid)
	if ppid > 1 {
		if argv, ok := readProcCmdline(ppid); ok && len(argv) >= 2 {
			base := strings.ToLower(filepath.Base(argv[0]))
			if (base == "subhop" || base == "subhop.exe") && argv[1] == "run" {
				return true
			}
		}
	}
	return false
}

func readProcCmdline(pid int) ([]string, bool) {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	parts := bytes.Split(raw, []byte{0})
	argv := make([]string, 0, len(parts))
	for i, p := range parts {
		// Drop only the trailing empty element produced by the terminating NUL byte.
		if i == len(parts)-1 && len(p) == 0 {
			continue
		}
		argv = append(argv, string(p))
	}
	return argv, len(argv) > 0
}

func procMatchesPane(pid int, muxName string, pane Pane) bool {
	switch muxName {
	case "rex":
		if val, ok := readProcEnvVar(pid, "REX_BLOCK"); ok && paneIDMatches(pane.ID, val) {
			return true
		}
		if pane.PID > 0 && isDescendantOf(pid, pane.PID) {
			return true
		}
	case "tmux":
		if val, ok := readProcEnvVar(pid, "TMUX_PANE"); ok && val == pane.ID {
			return true
		}
		if pane.PID > 0 && isDescendantOf(pid, pane.PID) {
			return true
		}
		if pane.TTY != "" {
			if target, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "fd", "0")); err == nil && target == pane.TTY {
				return true
			}
		}
	default:
		if pane.PID > 0 && isDescendantOf(pid, pane.PID) {
			return true
		}
	}
	return false
}

// readProcEnvVar reads only the single requested environment key from /proc/<pid>/environ
// and discards all other environment entries without storing or returning them.
func readProcEnvVar(pid int, key string) (string, bool) {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "environ"))
	if err != nil || len(raw) == 0 {
		return "", false
	}
	prefix := []byte(key + "=")
	for _, entry := range bytes.Split(raw, []byte{0}) {
		if bytes.HasPrefix(entry, prefix) {
			return strings.TrimSpace(string(entry[len(prefix):])), true
		}
	}
	return "", false
}

func readProcPPID(pid int) int {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil {
		return 0
	}
	// Format: pid (comm) state ppid ...; find last ')' because comm may contain spaces or parens.
	closeParen := bytes.LastIndexByte(raw, ')')
	if closeParen < 0 || closeParen+2 >= len(raw) {
		return 0
	}
	fields := strings.Fields(string(raw[closeParen+2:]))
	if len(fields) < 2 {
		return 0
	}
	ppid, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0
	}
	return ppid
}

func isSelfDescendantOf(ancestorPID int) bool {
	return isDescendantOf(os.Getpid(), ancestorPID)
}

func isDescendantOf(pid, ancestorPID int) bool {
	if pid <= 0 || ancestorPID <= 0 {
		return false
	}
	cur := pid
	for depth := 0; depth < 32 && cur > 1; depth++ {
		if cur == ancestorPID {
			return true
		}
		next := readProcPPID(cur)
		if next <= 0 || next == cur {
			break
		}
		cur = next
	}
	return false
}
