package quic

import "strings"

// SetCongestionControl configures the per-connection QUIC congestion
// controller ("bbr" or "cubic"). Empty string falls back to CHITANDA_QUIC_CC
// or BBR by default.
func (c *Config) SetCongestionControl(cc string) {
	if c == nil {
		return
	}
	c.congestionControl = strings.ToLower(strings.TrimSpace(cc))
}

// CongestionControl returns the configured per-connection congestion controller.
func (c *Config) CongestionControl() string {
	if c == nil {
		return ""
	}
	return c.congestionControl
}
