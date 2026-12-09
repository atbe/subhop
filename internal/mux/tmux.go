package mux

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Tmux implements Multiplexer on top of the tmux CLI.
type Tmux struct {
	Bin    string
	Getenv func(string) string
}

var (
	_ Multiplexer      = (*Tmux)(nil)
	_ PaneShellChecker = (*Tmux)(nil)
)

// NewTmux constructs a Tmux multiplexer wrapper using bin (default "tmux").
func NewTmux(bin string, getenv func(string) string) *Tmux {
	if strings.TrimSpace(bin) == "" {
		bin = "tmux"
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	return &Tmux{Bin: bin, Getenv: getenv}
}

func (t *Tmux) Name() string { return "tmux" }

const tmuxListFormat = "#{session_name}\x1f#{window_index}\x1f#{pane_index}\x1f#{pane_id}\x1f#{pane_current_command}\x1f#{pane_current_path}\x1f#{pane_pid}\x1f#{pane_tty}\x1f#{pane_in_mode}\x1f#{pane_title}"

func (t *Tmux) ListPanes(ctx context.Context, sessionFilter string) ([]Pane, error) {
	out, err := t.run(ctx, "list-panes", "-a", "-F", tmuxListFormat)
	if err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "no server running") || strings.Contains(low, "failed to connect to server") || strings.Contains(low, "no such file or directory") {
			if strings.TrimSpace(sessionFilter) != "" {
				return nil, fmt.Errorf("tmux session %q not found (no tmux server running)", sessionFilter)
			}
			return nil, nil
		}
		return nil, fmt.Errorf("tmux list-panes: %w", err)
	}

	selfPane := strings.TrimSpace(t.Getenv("TMUX_PANE"))
	filter := strings.TrimSpace(sessionFilter)

	var panes []Pane
	matchedSession := false
	for _, line := range strings.Split(strings.TrimRight(string(out), "\r\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var (
			sessName, winIdx, paneIdx, paneID, curCmd, curPath, title, paneTTY string
			panePID                                                            int
			inCopyMode                                                         bool
		)
		if strings.Contains(line, "\x1f") {
			parts := strings.SplitN(line, "\x1f", 10)
			if len(parts) < 4 {
				continue
			}
			sessName = parts[0]
			winIdx = parts[1]
			paneIdx = parts[2]
			paneID = parts[3]
			if len(parts) > 4 {
				curCmd = parts[4]
			}
			if len(parts) > 5 {
				curPath = parts[5]
			}
			if len(parts) > 6 {
				if parsed, perr := strconv.Atoi(strings.TrimSpace(parts[6])); perr == nil {
					panePID = parsed
				}
			}
			if len(parts) > 7 {
				paneTTY = strings.TrimSpace(parts[7])
			}
			if len(parts) > 8 {
				inCopyMode = strings.TrimSpace(parts[8]) == "1"
			}
			if len(parts) > 9 {
				title = parts[9]
			}
		} else {
			parts := strings.Split(line, "\t")
			if len(parts) < 4 {
				continue
			}
			sessName = parts[0]
			winIdx = parts[1]
			paneIdx = parts[2]
			paneID = parts[3]
			if len(parts) > 4 {
				curCmd = parts[4]
			}
			if len(parts) > 5 {
				curPath = parts[5]
			}
			if len(parts) > 6 {
				title = parts[6]
			}
			if len(parts) > 7 {
				if parsed, perr := strconv.Atoi(strings.TrimSpace(parts[7])); perr == nil {
					panePID = parsed
				}
			}
			if len(parts) > 8 {
				paneTTY = strings.TrimSpace(parts[8])
			}
			if len(parts) > 9 {
				inCopyMode = strings.TrimSpace(parts[9]) == "1"
			}
		}
		if filter != "" && sessName != filter {
			continue
		}
		matchedSession = true
		label := title
		if label == "" {
			label = curCmd
		}
		isSelf := (selfPane != "" && paneID == selfPane) || (panePID > 0 && isSelfDescendantOf(panePID))
		panes = append(panes, Pane{
			ID:             paneID,
			Session:        sessName,
			Window:         winIdx + "." + paneIdx,
			Label:          label,
			CurrentCommand: curCmd,
			CurrentPath:    curPath,
			PID:            panePID,
			TTY:            paneTTY,
			IsSelf:         isSelf,
			InCopyMode:     inCopyMode,
		})
	}

	if filter != "" && !matchedSession {
		return nil, fmt.Errorf("tmux session %q not found", filter)
	}
	return panes, nil
}

func (t *Tmux) Capture(ctx context.Context, paneID string) (string, error) {
	out, err := t.run(ctx, "capture-pane", "-p", "-J", "-t", paneID, "-S", "-200")
	if err != nil {
		return "", fmt.Errorf("tmux capture-pane %s: %w", paneID, err)
	}
	return string(out), nil
}

// IsPaneIdleAtShell queries tmux for the pane's live foreground command so reload
// recovery never injects commands into a newly starting TUI or another program.
func (t *Tmux) IsPaneIdleAtShell(ctx context.Context, paneID string) (bool, bool) {
	out, err := t.run(ctx, "display-message", "-p", "-t", paneID, "#{pane_current_command}")
	if err != nil {
		return false, false
	}
	cmd := strings.ToLower(strings.TrimSpace(string(out)))
	if cmd == "" {
		return false, false
	}
	return isInteractiveShellName(cmd), true
}

func (t *Tmux) SendText(ctx context.Context, paneID string, text string) error {
	if _, err := t.run(ctx, "send-keys", "-t", paneID, "-l", "--", text); err != nil {
		return fmt.Errorf("tmux send-keys -l %s: %w", paneID, err)
	}
	return nil
}

func (t *Tmux) SendKey(ctx context.Context, paneID string, key Key) error {
	tmuxKey, err := mapTmuxKey(key)
	if err != nil {
		return err
	}
	if _, err := t.run(ctx, "send-keys", "-t", paneID, tmuxKey); err != nil {
		return fmt.Errorf("tmux send-keys %s (%s): %w", paneID, tmuxKey, err)
	}
	return nil
}

func mapTmuxKey(k Key) (string, error) {
	switch k {
	case KeyEnter:
		return "Enter", nil
	case KeyEscape:
		return "Escape", nil
	case KeyCtrlC:
		return "C-c", nil
	case KeyCtrlU:
		return "C-u", nil
	default:
		return "", fmt.Errorf("unsupported tmux key %q", k)
	}
}

func (t *Tmux) run(ctx context.Context, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, t.Bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("%w: %s", err, msg)
		}
		return nil, err
	}
	return stdout.Bytes(), nil
}
