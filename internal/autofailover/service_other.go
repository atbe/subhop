//go:build !linux && !darwin

package autofailover

import (
	"context"
	"errors"
)

var errUnsupportedServicePlatform = errors.New("background service installation is only supported on Linux (systemd --user) and macOS (launchd); run 'subhop auto run' or schedule 'subhop auto tick --daemon'")

// InstallService reports that OS service installation is unsupported on this platform.
func InstallService(_ context.Context, _ ServiceConfig) (ServiceStatus, error) {
	return ServiceStatus{Supported: false, Manager: "unsupported"}, errUnsupportedServicePlatform
}

// UninstallService reports that OS service uninstallation is unsupported on this platform.
func UninstallService(_ context.Context, _ ServiceConfig) (ServiceStatus, error) {
	return ServiceStatus{Supported: false, Manager: "unsupported"}, errUnsupportedServicePlatform
}

// PauseService is a no-op on platforms without a managed background service.
func PauseService(_ context.Context, _ ServiceConfig) (ServiceStatus, error) {
	return ServiceStatus{Supported: false, Manager: "unsupported", Detail: "use 'subhop auto run'"}, nil
}

// ResumeService is a no-op on platforms without a managed background service.
func ResumeService(_ context.Context, _ ServiceConfig) (ServiceStatus, error) {
	return ServiceStatus{Supported: false, Manager: "unsupported", Detail: "use 'subhop auto run'"}, nil
}

// QueryService reports unsupported service manager status on this platform.
func QueryService(_ context.Context, _ ServiceConfig) (ServiceStatus, error) {
	return ServiceStatus{Supported: false, Manager: "unsupported", Detail: "use 'subhop auto run'"}, nil
}
