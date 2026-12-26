//go:build lite

package agent

import (
	"encoding/json"
	"log"
	"time"

	"github.com/violetaini/relaydock-agent/internal/collector"
)

type embeddedXrayRef *struct{}

// WSLimiterConfigPayload keeps wire compatibility in lite builds without importing limiter/embedded.
type WSLimiterConfigPayload struct {
	InboundTag         string                `json:"inbound_tag"`
	NodeLimit          uint64                `json:"node_limit"`
	InboundSharedLimit bool                  `json:"inbound_shared_limit,omitempty"`
	Users              []WSUserLimitInfo     `json:"users"`
	WireGuardPeers     []WSWireGuardPeerUser `json:"wireguard_peers,omitempty"`
	AutoSpeedRules     []json.RawMessage     `json:"auto_speed_rules,omitempty"`
}

func (c *Client) hasEmbeddedXray() bool { return false }

func (c *Client) embeddedXrayRunning() bool { return false }

func (c *Client) collectEmbeddedStats() (*collector.XrayStats, bool) { return nil, false }

func (c *Client) attachEmbeddedTrafficPayload(_ map[string]interface{}, _ *collector.XrayStats, now time.Time) {
	c.lastTrafficTime = now
}

func (c *Client) evaluateSpeedLimits() {}

func (c *Client) handleLimiterConfig(_ WSLimiterConfigPayload) {
	log.Printf("[Agent] Ignoring limiter_config in lite probe edition")
}

func (c *Client) collectOnlineUsers() map[string][]string { return nil }

func snapshotDeviceKicks() map[string]int64 { return nil }
