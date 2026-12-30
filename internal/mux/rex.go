package mux

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
)

// Rex implements Multiplexer on top of the rex terminal multiplexer CLI.
type Rex struct {
	Bin    string
	Getenv func(string) string

	mu            sync.RWMutex
	blockSessions map[string]string
	noUnwrap      bool
}

var (
	_ Multiplexer           = (*Rex)(nil)
	_ BlockProcessInspector = (*Rex)(nil)
	_ PaneShellChecker      = (*Rex)(nil)
)

type rexProcessResponse struct {
	Child      *rexProcessInfo `json:"child"`
	Foreground *rexProcessInfo `json:"foreground"`
}

type rexProcessInfo struct {
	PID int `json:"pid"`
}

// InspectBlockPIDs queries rex's native `block call process` RPC for the block's shell and foreground PIDs.
func (r *Rex) InspectBlockPIDs(ctx context.Context, paneID string) (int, int) {
	args := []string{"block", "call"}
	args = append(args, r.blockTargetArgs(paneID)...)
	args = append(args, "process")
	out, err := r.run(ctx, nil, args...)
	if err != nil {
		return 0, 0
	}
	var resp rexProcessResponse
	if err := json.Unmarshal(out, &resp); err != nil {
		return 0, 0
	}
	var shellPID, fgPID int
	if resp.Child != nil {
		shellPID = resp.Child.PID
	}
	if resp.Foreground != nil {
		fgPID = resp.Foreground.PID
	}
	return shellPID, fgPID
}

// IsPaneIdleAtShell reports whether the block's foreground process is its shell process.
func (r *Rex) IsPaneIdleAtShell(ctx context.Context, paneID string) (bool, bool) {
	shellPID, fgPID := r.InspectBlockPIDs(ctx, paneID)
	if shellPID <= 0 || fgPID <= 0 {
		return false, false
	}
	return fgPID == shellPID, true
}

func (r *Rex) recordBlockSession(blockID, sessionArg string) {
	if blockID == "" || sessionArg == "" {
		return
	}
	r.mu.Lock()
	if r.blockSessions == nil {
		r.blockSessions = make(map[string]string)
	}
	r.blockSessions[blockID] = sessionArg
	r.mu.Unlock()
}

func (r *Rex) blockTargetArgs(paneID string) []string {
	r.mu.RLock()
	sess := r.blockSessions[paneID]
	r.mu.RUnlock()
	if sess != "" {
		return []string{"-s", sess, "-b", paneID}
	}
	return []string{"-b", paneID}
}

// NewRex constructs a Rex multiplexer wrapper using bin (default "rex").
func NewRex(bin string, getenv func(string) string) *Rex {
	if strings.TrimSpace(bin) == "" {
		bin = "rex"
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	return &Rex{Bin: bin, Getenv: getenv}
}

const maxRexListConcurrency = 8

func (r *Rex) Name() string { return "rex" }

// HasLiveSessions reports whether rex currently has at least one active session
// using a single `rex ls --json` call (avoiding per-session `block ls` fanout during auto-detection).
func (r *Rex) HasLiveSessions(ctx context.Context) bool {
	out, err := r.run(ctx, nil, "ls", "--json")
	if err != nil {
		return false
	}
	var resp rexSessionsResponse
	if err := json.Unmarshal(out, &resp); err != nil {
		return false
	}
	return len(resp.Sessions) > 0
}

type rexSessionsResponse struct {
	Sessions []rexSession `json:"sessions"`
}

type rexSession struct {
	SessionID string `json:"session_id"`
	Label     string `json:"label"`
}

type rexBlocksResponse struct {
	Blocks []rexBlock `json:"blocks"`
}

type rexBlock struct {
	BlockID     string `json:"block_id"`
	Label       string `json:"label"`
	CreatorName string `json:"creator_name"`
	Flavor      string `json:"flavor"`
	WindowID    string `json:"window_id"`
}

func (r *Rex) ListPanes(ctx context.Context, sessionFilter string) ([]Pane, error) {
	out, err := r.run(ctx, nil, "ls", "--json")
	if err != nil {
		return nil, fmt.Errorf("rex ls: %w", err)
	}
	var resp rexSessionsResponse
	if err := json.Unmarshal(out, &resp); err != nil {
		return nil, fmt.Errorf("parse rex ls json: %w", err)
	}

	selfBlock := strings.TrimSpace(r.Getenv("REX_BLOCK"))
	filter := strings.TrimSpace(sessionFilter)

	matched := make([]rexSession, 0, len(resp.Sessions))
	for _, sess := range resp.Sessions {
		if filter != "" && sess.Label != filter && sess.SessionID != filter {
			continue
		}
		matched = append(matched, sess)
	}

	if filter != "" && len(matched) == 0 {
		return nil, fmt.Errorf("rex session %q not found", filter)
	}
	if len(matched) == 0 {
		return nil, nil
	}

	type sessionResult struct {
		panes []Pane
		err   error
	}
	results := make([]sessionResult, len(matched))

	sem := make(chan struct{}, maxRexListConcurrency)
	var wg sync.WaitGroup
	for i, sess := range matched {
		wg.Add(1)
		go func(idx int, s rexSession) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			sessionArg := s.SessionID
			if sessionArg == "" {
				sessionArg = s.Label
			}
			bout, berr := r.run(ctx, nil, "block", "ls", "-s", sessionArg, "--json", "--short=false")
			if berr != nil {
				results[idx].err = fmt.Errorf("rex block ls (%s): %w", s.Label, berr)
				return
			}
			var bresp rexBlocksResponse
			if uerr := json.Unmarshal(bout, &bresp); uerr != nil {
				results[idx].err = fmt.Errorf("parse rex block ls json (%s): %w", s.Label, uerr)
				return
			}
			sessPanes := make([]Pane, 0, len(bresp.Blocks))
			for _, blk := range bresp.Blocks {
				if !isRexTerminalBlock(blk) {
					continue
				}
				r.recordBlockSession(blk.BlockID, sessionArg)
				isSelf := selfBlock != "" && paneIDMatches(blk.BlockID, selfBlock)
				sessPanes = append(sessPanes, Pane{
					ID:        blk.BlockID,
					Session:   s.Label,
					SessionID: s.SessionID,
					Window:    blk.WindowID,
					Label:     blk.Label,
					IsSelf:    isSelf,
				})
			}
			results[idx].panes = sessPanes
		}(i, sess)
	}
	wg.Wait()

	var panes []Pane
	for _, sr := range results {
		if sr.err != nil {
			return nil, sr.err
		}
		panes = append(panes, sr.panes...)
	}
	return panes, nil
}

func isRexTerminalBlock(b rexBlock) bool {
	if b.CreatorName == "" && b.Flavor == "" {
		return true
	}
	if strings.Contains(strings.ToLower(b.CreatorName), "terminal") {
		return true
	}
	return strings.Contains(strings.ToLower(b.Flavor), "terminal")
}

func (r *Rex) Capture(ctx context.Context, paneID string) (string, error) {
	r.mu.RLock()
	skipUnwrap := r.noUnwrap
	r.mu.RUnlock()

	base := append([]string{"capture"}, r.blockTargetArgs(paneID)...)
	if !skipUnwrap {
		args := append(append([]string{}, base...), "--unwrap", "--trim")
		out, err := r.run(ctx, nil, args...)
		if err == nil {
			return string(out), nil
		}
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "unknown flag") || strings.Contains(low, "unrecognized") || strings.Contains(low, "flag provided but not defined") {
			r.mu.Lock()
			r.noUnwrap = true
			r.mu.Unlock()
		} else {
			return "", fmt.Errorf("rex capture %s: %w", paneID, err)
		}
	}

	args := append(append([]string{}, base...), "--trim")
	out, err := r.run(ctx, nil, args...)
	if err != nil {
		return "", fmt.Errorf("rex capture %s: %w", paneID, err)
	}
	return string(out), nil
}

func (r *Rex) SendText(ctx context.Context, paneID string, text string) error {
	// Pass text via stdin so leading hyphens never confuse flag parsing and text stays out of argv.
	args := append([]string{"send"}, r.blockTargetArgs(paneID)...)
	if _, err := r.run(ctx, strings.NewReader(text), args...); err != nil {
		return fmt.Errorf("rex send %s: %w", paneID, err)
	}
	return nil
}

func (r *Rex) SendKey(ctx context.Context, paneID string, key Key) error {
	rexKey, err := mapRexKey(key)
	if err != nil {
		return err
	}
	args := append([]string{"send-key"}, r.blockTargetArgs(paneID)...)
	args = append(args, rexKey)
	if _, err := r.run(ctx, nil, args...); err != nil {
		return fmt.Errorf("rex send-key %s (%s): %w", paneID, rexKey, err)
	}
	return nil
}

func mapRexKey(k Key) (string, error) {
	switch k {
	case KeyEnter:
		return "enter", nil
	case KeyEscape:
		return "escape", nil
	case KeyCtrlC:
		return "ctrl+c", nil
	case KeyCtrlU:
		return "ctrl+u", nil
	default:
		return "", fmt.Errorf("unsupported rex key %q", k)
	}
}

func (r *Rex) run(ctx context.Context, stdin *strings.Reader, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, r.Bin, args...)
	if stdin != nil {
		cmd.Stdin = stdin
	}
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
