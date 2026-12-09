//go:build !linux && !darwin

package mux

import "context"

func inspectPaneProcess(_ context.Context, _ string, _ Pane) (ProcInfo, error) {
	return ProcInfo{}, nil
}

func isSelfDescendantOf(_ int) bool {
	return false
}
