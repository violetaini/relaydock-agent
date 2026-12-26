//go:build !linux && !windows

package agent

import (
	"context"
	"errors"
)

func webSSHWorkerDiagnostic(string) (bool, string) { return false, "requires_linux_systemd" }
func protectDefaultWebSSHConfig(string)            {}
func webSSHOperatorEnabled(string) bool            { return false }
func webSSHOperatorEnabledCached(string) bool      { return false }

func startWebSSHWorker(context.Context, string, string) (webSSHTerminal, error) {
	return nil, errors.New("terminal worker requires Linux systemd")
}
