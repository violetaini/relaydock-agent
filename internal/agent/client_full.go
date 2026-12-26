//go:build !lite

package agent

import (
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/violetaini/relaydock-agent/internal/collector"
	"github.com/violetaini/relaydock-agent/internal/embedded"
	"github.com/violetaini/relaydock-agent/internal/limiter"
)

type embeddedXrayRef = *embedded.EmbeddedXray

// WSLimiterConfigPayload 是主控端下发的限速配置。
type WSLimiterConfigPayload struct {
	InboundTag         string                        `json:"inbound_tag"`
	NodeLimit          uint64                        `json:"node_limit"`
	InboundSharedLimit bool                          `json:"inbound_shared_limit,omitempty"`
	Users              []WSUserLimitInfo             `json:"users"`
	WireGuardPeers     []WSWireGuardPeerUser         `json:"wireguard_peers,omitempty"`
	AutoSpeedRules     []embedded.AutoSpeedLimitRule `json:"auto_speed_rules,omitempty"`
}

// SetEmbeddedXray 设置嵌入模式的 Xray 实例。
func (c *Client) SetEmbeddedXray(ex *embedded.EmbeddedXray) {
	c.embeddedXray = ex
	log.Printf("[Agent] Embedded Xray reference updated (non-nil=%v)", ex != nil)
}

// GetEmbeddedXray 返回嵌入模式的 Xray 实例。
func (c *Client) GetEmbeddedXray() *embedded.EmbeddedXray {
	return c.embeddedXray
}

func (c *Client) hasEmbeddedXray() bool {
	return c.embeddedXray != nil
}

func (c *Client) embeddedXrayRunning() bool {
	return c.embeddedXray != nil && c.embeddedXray.IsRunning()
}

func (c *Client) collectEmbeddedStats() (*collector.XrayStats, bool) {
	if c.embeddedXray == nil {
		return nil, false
	}
	if stats := c.embeddedXray.CollectStats(); stats != nil {
		return stats, true
	}
	return &collector.XrayStats{
		Inbound:  make(map[string]collector.TrafficData),
		Outbound: make(map[string]collector.TrafficData),
		User:     make(map[string]collector.TrafficData),
	}, true
}

func (c *Client) attachEmbeddedTrafficPayload(payloadMap map[string]interface{}, stats *collector.XrayStats, now time.Time) {
	if c.embeddedXray != nil {
		onlineUsers := c.collectOnlineUsers()
		if len(onlineUsers) > 0 {
			payloadMap["online_users"] = onlineUsers
		}

		if l := c.embeddedXray.GetLimiter(); l != nil {
			if cc := l.ConnCountSnapshot(); len(cc) > 0 {
				payloadMap["conn_counts"] = cc
			}
		}

		if monitor := c.embeddedXray.GetSpeedMonitor(); monitor != nil && stats != nil {
			userDeltas := make(map[string]int64, len(stats.User))
			hadBaseline := c.lastTrafficUserSnap != nil && !c.lastTrafficTime.IsZero()
			nextSnap := make(map[string]int64, len(stats.User))
			for email, td := range stats.User {
				total := td.Uplink + td.Downlink
				nextSnap[email] = total
				if hadBaseline {
					prev := c.lastTrafficUserSnap[email]
					delta := total - prev
					if total < prev {
						delta = total
					}
					if delta > 0 {
						userDeltas[email] = delta
					}
				}
			}
			c.lastTrafficUserSnap = nextSnap

			elapsed := now.Sub(c.lastTrafficTime)
			if hadBaseline && elapsed > 0 && c.lastLimitEvalTime.IsZero() {
				monitor.Evaluate(userDeltas, elapsed)
			}
			if speeds := monitor.GetUserSpeeds(); len(speeds) > 0 {
				payloadMap["user_speeds"] = speeds
			}
		}
	}
	c.lastTrafficTime = now
}

// 基于流量快照评估自动限速规则（每个 speed tick 调用）。
func (c *Client) evaluateSpeedLimits() {
	if c.embeddedXray == nil {
		return
	}
	monitor := c.embeddedXray.GetSpeedMonitor()
	if monitor == nil {
		return
	}

	now := time.Now()
	snapshot := c.embeddedXray.SnapshotUserTraffic()
	if snapshot == nil {
		return
	}

	if c.lastLimitEvalTime.IsZero() || c.lastUserTrafficSnap == nil {
		c.lastLimitEvalTime = now
		c.lastUserTrafficSnap = snapshot
		return
	}

	elapsed := now.Sub(c.lastLimitEvalTime)
	if elapsed <= 0 {
		return
	}

	userDeltas := make(map[string]int64, len(snapshot))
	for email, total := range snapshot {
		prev := c.lastUserTrafficSnap[email]
		delta := total - prev
		if delta > 0 {
			userDeltas[email] = delta
		}
	}

	c.lastLimitEvalTime = now
	c.lastUserTrafficSnap = snapshot

	monitor.Evaluate(userDeltas, elapsed)
}

func (c *Client) handleLimiterConfig(payload WSLimiterConfigPayload) {
	if !strings.EqualFold(c.config.XrayMode, "embedded") {
		log.Printf("[Agent] Ignoring limiter_config: not in embedded mode")
		return
	}
	if !c.HasProFeature("limiter") {
		log.Printf("[Agent] Ignoring limiter_config: limiter feature not licensed")
		return
	}

	users := make([]limiter.UserInfo, len(payload.Users))
	for i, u := range payload.Users {
		users[i] = limiter.UserInfo{
			UID:         u.UID,
			Email:       u.Email,
			SpeedLimit:  u.SpeedLimit,
			DeviceLimit: u.DeviceLimit,
			ConnGroup:   u.ConnGroup,
			Denied:      u.Denied,
		}
	}
	wgPeers := make([]limiter.WireGuardPeerUser, len(payload.WireGuardPeers))
	for i, p := range payload.WireGuardPeers {
		wgPeers[i] = limiter.WireGuardPeerUser{
			Address: p.Address,
			Email:   p.Email,
		}
	}
	snapshot := limiter.PersistentInboundSnapshot{
		InboundTag:         payload.InboundTag,
		NodeLimit:          payload.NodeLimit,
		InboundSharedLimit: payload.InboundSharedLimit,
		Users:              users,
		WireGuardPeers:     wgPeers,
	}
	var runtimeLimiter *limiter.Limiter
	var apply func() error
	if c.embeddedXray != nil {
		apply = func() error {
			runtimeLimiter = c.embeddedXray.GetLimiter()
			if runtimeLimiter == nil {
				return fmt.Errorf("embedded limiter is not available")
			}
			runtimeLimiter.SyncInboundLimiterWithSharedLimit(payload.InboundTag, payload.NodeLimit, payload.InboundSharedLimit, users, wgPeers...)
			return nil
		}
	}
	if err := limiter.PersistAndApplyInboundSnapshot(snapshot, apply); err != nil {
		log.Printf("[Agent] Refusing limiter_config with non-durable state: %v", err)
		return
	}
	if runtimeLimiter == nil {
		log.Printf("[Agent] Limiter state persisted for the next embedded Xray start")
		return
	}

	if monitor := c.embeddedXray.GetSpeedMonitor(); monitor != nil {
		monitor.SetLimiter(runtimeLimiter)
		monitor.UpdateTagRules(payload.InboundTag, payload.AutoSpeedRules)
		log.Printf("[Agent] Updated auto speed rules for inbound %s: %d rules", payload.InboundTag, len(payload.AutoSpeedRules))
	}

	var userSpeeds []string
	for _, u := range users {
		userSpeeds = append(userSpeeds, fmt.Sprintf("%s=%dB/s", u.Email, u.SpeedLimit))
	}
	log.Printf("[Agent] Updated limiter for inbound %s: %d users, node_limit=%d, inbound_shared_limit=%v, per-user=[%s]",
		payload.InboundTag, len(users), payload.NodeLimit, payload.InboundSharedLimit, strings.Join(userSpeeds, ","))
}

// 采集所有 inbound 的在线设备信息。
func (c *Client) collectOnlineUsers() map[string][]string {
	if c.embeddedXray == nil {
		return nil
	}
	seen := make(map[string]map[string]struct{})
	tags := c.embeddedXray.ListInbounds()
	for _, tag := range tags {
		users := c.embeddedXray.GetOnlineUsers(tag)
		for email, ips := range users {
			ipSet := seen[email]
			if ipSet == nil {
				ipSet = make(map[string]struct{}, len(ips))
				seen[email] = ipSet
			}
			for _, ip := range ips {
				ipSet[ip] = struct{}{}
			}
		}
	}
	result := make(map[string][]string, len(seen))
	for email, ipSet := range seen {
		ips := make([]string, 0, len(ipSet))
		for ip := range ipSet {
			ips = append(ips, ip)
		}
		result[email] = ips
	}
	return result
}

func snapshotDeviceKicks() map[string]int64 {
	return limiter.SnapshotKickCounter()
}
