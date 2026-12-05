//go:build !linux

package agent

import (
	"context"
	"encoding/json"
)

func (c *Client) probeSwitchAvailable() bool {
	ready, _ := c.probeSwitchDiagnostic()
	return ready
}

func (c *Client) probeSwitchDiagnostic() (bool, string) {
	return false, "unsupported_platform"
}

func (c *Client) dispatchProbeSwitch(context.Context, json.RawMessage) {}
