package embedded

import (
	"log"
	"strings"
	"sync"
	"time"

	"github.com/violetaini/relaydock-agent/internal/limiter"
)

type AutoSpeedLimitRule struct {
	Type             string  `json:"type"`              // "sustained" | "burst"
	ThresholdMbps    float64 `json:"threshold_mbps"`    // 触发阈值 (Mbps)
	SustainedSeconds int     `json:"sustained_seconds"` // sustained: 持续时长; burst: 单次最短时长
	WindowSeconds    int     `json:"window_seconds"`    // burst: 时间窗口
	BurstCount       int     `json:"burst_count"`       // burst: 窗口内触发次数
	LimitMbps        float64 `json:"limit_mbps"`        // 限速后速率 (Mbps)
	LimitDuration    int     `json:"limit_duration"`    // 限速持续时间 (秒)
}

type userSpeedState struct {
	sustainedStart time.Time
	burstEvents    []time.Time
	limitedUntil   time.Time
	limitGen       uint64
	restoreTimer   *time.Timer
}

type SpeedMonitor struct {
	mu         sync.Mutex
	rules      []AutoSpeedLimitRule            // global fallback rules (legacy UpdateRules)
	rulesByTag map[string][]AutoSpeedLimitRule // per-inbound tag rules (authoritative when present)
	userState  map[string]*userSpeedState      // key: "tag\x00email" or email for global fallback
	userSpeeds map[string]int64                // email → Bytes/s
	limiter    *limiter.Limiter
}

func NewSpeedMonitor() *SpeedMonitor {
	return &SpeedMonitor{
		rulesByTag: make(map[string][]AutoSpeedLimitRule),
		userState:  make(map[string]*userSpeedState),
		userSpeeds: make(map[string]int64),
	}
}

func (m *SpeedMonitor) SetLimiter(l *limiter.Limiter) {
	m.mu.Lock()
	m.limiter = l
	if l != nil {
		for tag, rules := range m.rulesByTag {
			l.SetAutoSpeedRulesEnabled(tag, len(rules) > 0)
		}
	}
	m.mu.Unlock()
}

func (m *SpeedMonitor) UpdateRules(rules []AutoSpeedLimitRule) {
	copied := append([]AutoSpeedLimitRule(nil), rules...)
	m.mu.Lock()
	m.rules = copied
	m.mu.Unlock()
}

// UpdateTagRules sets or clears the auto speed limit rules scoped to a specific inbound tag.
// Passing an empty slice clears the rules for that tag and restores any active auto-limit on it.
func (m *SpeedMonitor) UpdateTagRules(tag string, rules []AutoSpeedLimitRule) {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return
	}
	copied := append([]AutoSpeedLimitRule(nil), rules...)
	m.mu.Lock()
	l := m.limiter
	var restoreEmails []string
	if len(copied) == 0 {
		delete(m.rulesByTag, tag)
		prefix := tag + "\x00"
		for key, st := range m.userState {
			if strings.HasPrefix(key, prefix) {
				if st.restoreTimer != nil {
					st.restoreTimer.Stop()
					st.restoreTimer = nil
				}
				st.limitGen++
				delete(m.userState, key)
				restoreEmails = append(restoreEmails, strings.TrimPrefix(key, prefix))
			}
		}
	} else {
		m.rulesByTag[tag] = copied
	}
	if l != nil {
		l.SetAutoSpeedRulesEnabled(tag, len(copied) > 0)
	}
	m.mu.Unlock()

	if l != nil {
		for _, email := range restoreEmails {
			l.SetUserSpeed(tag, email, 0)
		}
	}
}

func (m *SpeedMonitor) GetUserSpeeds() map[string]int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	result := make(map[string]int64, len(m.userSpeeds))
	for k, v := range m.userSpeeds {
		result[k] = v
	}
	return result
}

func (m *SpeedMonitor) Evaluate(userDeltas map[string]int64, elapsed time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if elapsed <= 0 {
		return
	}

	now := time.Now()
	secs := elapsed.Seconds()

	for email := range m.userSpeeds {
		delete(m.userSpeeds, email)
	}

	for email, delta := range userDeltas {
		speed := int64(float64(delta) / secs)
		if speed < 0 {
			speed = 0
		}
		m.userSpeeds[email] = speed
	}

	if m.limiter == nil || (len(m.rules) == 0 && len(m.rulesByTag) == 0) {
		return
	}

	activeKeys := make(map[string]struct{})
	for email, speed := range m.userSpeeds {
		if len(m.rulesByTag) > 0 {
			tags := m.limiter.TagsForEmail(email)
			matchedTagRule := false
			for _, tag := range tags {
				tagRules := m.rulesByTag[tag]
				if len(tagRules) == 0 {
					continue
				}
				matchedTagRule = true
				stateKey := tag + "\x00" + email
				activeKeys[stateKey] = struct{}{}
				m.evaluateRulesForTarget(stateKey, tag, email, tagRules, speed, now, elapsed)
			}
			if !matchedTagRule && len(m.rules) > 0 {
				activeKeys[email] = struct{}{}
				m.evaluateRulesForTarget(email, "", email, m.rules, speed, now, elapsed)
			}
			continue
		}

		activeKeys[email] = struct{}{}
		m.evaluateRulesForTarget(email, "", email, m.rules, speed, now, elapsed)
	}

	for stateKey, state := range m.userState {
		if _, active := activeKeys[stateKey]; active {
			continue
		}
		var tag, email string
		if idx := strings.IndexByte(stateKey, '\x00'); idx >= 0 {
			tag = stateKey[:idx]
			email = stateKey[idx+1:]
		} else {
			email = stateKey
		}
		var rules []AutoSpeedLimitRule
		if tag != "" {
			rules = m.rulesByTag[tag]
		} else {
			rules = m.rules
		}
		if len(rules) > 0 {
			m.evaluateRulesForTarget(stateKey, tag, email, rules, 0, now, elapsed)
		} else {
			state.sustainedStart = time.Time{}
			state.burstEvents = nil
		}
		if now.After(state.limitedUntil) && state.sustainedStart.IsZero() && len(state.burstEvents) == 0 {
			if state.restoreTimer != nil {
				state.restoreTimer.Stop()
				state.restoreTimer = nil
			}
			delete(m.userState, stateKey)
		}
	}
}

func (m *SpeedMonitor) evaluateRulesForTarget(stateKey, tag, email string, rules []AutoSpeedLimitRule, speed int64, now time.Time, elapsed time.Duration) {
	state := m.userState[stateKey]
	if state == nil {
		state = &userSpeedState{}
		m.userState[stateKey] = state
	}

	if now.Before(state.limitedUntil) {
		return
	}

	for _, rule := range rules {
		thresholdBytes := int64(rule.ThresholdMbps * 1000000 / 8)
		exceeds := speed > thresholdBytes

		switch rule.Type {
		case "sustained":
			m.evalSustained(stateKey, tag, email, state, rule, exceeds, now)
		case "burst":
			m.evalBurst(stateKey, tag, email, state, rule, exceeds, now, elapsed)
		}

		if now.Before(state.limitedUntil) {
			break
		}
	}
}

func (m *SpeedMonitor) evalSustained(stateKey, tag, email string, state *userSpeedState, rule AutoSpeedLimitRule, exceeds bool, now time.Time) {
	if !exceeds {
		state.sustainedStart = time.Time{}
		return
	}
	if state.sustainedStart.IsZero() {
		state.sustainedStart = now
		return
	}
	if now.Sub(state.sustainedStart).Seconds() >= float64(rule.SustainedSeconds) {
		m.applyLimit(stateKey, tag, email, state, rule, now)
		state.sustainedStart = time.Time{}
	}
}

func (m *SpeedMonitor) evalBurst(stateKey, tag, email string, state *userSpeedState, rule AutoSpeedLimitRule, exceeds bool, now time.Time, elapsed time.Duration) {
	window := time.Duration(rule.WindowSeconds) * time.Second
	minDuration := time.Duration(rule.SustainedSeconds) * time.Second

	cutoff := now.Add(-window)
	var kept []time.Time
	for _, t := range state.burstEvents {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	state.burstEvents = kept

	if exceeds {
		if state.sustainedStart.IsZero() {
			state.sustainedStart = now
		}
	} else {
		if !state.sustainedStart.IsZero() && now.Sub(state.sustainedStart) >= minDuration {
			state.burstEvents = append(state.burstEvents, now)
		}
		state.sustainedStart = time.Time{}
	}

	if len(state.burstEvents) >= rule.BurstCount {
		m.applyLimit(stateKey, tag, email, state, rule, now)
		state.burstEvents = nil
		state.sustainedStart = time.Time{}
	}
}

func (m *SpeedMonitor) applyLimit(stateKey, tag, email string, state *userSpeedState, rule AutoSpeedLimitRule, now time.Time) {
	limitBytes := uint64(rule.LimitMbps * 1000000 / 8)
	duration := time.Duration(rule.LimitDuration) * time.Second
	state.limitedUntil = now.Add(duration)
	state.limitGen++
	gen := state.limitGen
	if state.restoreTimer != nil {
		state.restoreTimer.Stop()
		state.restoreTimer = nil
	}

	l := m.limiter
	applyTag := func(targetSpeed uint64) {
		if tag != "" {
			l.SetUserSpeed(tag, email, targetSpeed)
			return
		}
		l.InboundInfo.Range(func(key, _ interface{}) bool {
			t := key.(string)
			l.SetUserSpeed(t, email, targetSpeed)
			return true
		})
	}
	applyTag(limitBytes)

	log.Printf("[AutoLimit] User %s (tag=%s) limited to %.0f Mbps for %ds (rule: %s, threshold: %.0f Mbps)",
		email, tag, rule.LimitMbps, rule.LimitDuration, rule.Type, rule.ThresholdMbps)

	emailCopy := email
	tagCopy := tag
	stateKeyCopy := stateKey
	state.restoreTimer = time.AfterFunc(duration, func() {
		m.mu.Lock()
		cur := m.userState[stateKeyCopy]
		stillCurrent := cur != nil && cur.limitGen == gen
		if stillCurrent {
			cur.restoreTimer = nil
		}
		m.mu.Unlock()
		if !stillCurrent {
			return
		}
		if tagCopy != "" {
			l.SetUserSpeed(tagCopy, emailCopy, 0)
		} else {
			l.InboundInfo.Range(func(key, _ interface{}) bool {
				t := key.(string)
				l.SetUserSpeed(t, emailCopy, 0)
				return true
			})
		}
		log.Printf("[AutoLimit] User %s (tag=%s) speed limit restored", emailCopy, tagCopy)
	})
}
