//go:build !linux && !darwin

package mux

import "context"

func inspectPaneProcessForProvider(_ context.Context, _ string, _ Pane, _ string) (ProcInfo, error) {
	return ProcInfo{}, nil
}

func isSelfDescendantOf(_ int) bool {
	return false
}
