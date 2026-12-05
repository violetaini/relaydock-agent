//go:build !linux

package agent

import (
	"context"
	"encoding/json"
)

func (c *Client) probeSwitchAvailable() bool                           { return false }
func (c *Client) dispatchProbeSwitch(context.Context, json.RawMessage) {}
