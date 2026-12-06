package agent

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProbePingTarget 是主控下发的一个 ping 目标。
type ProbePingTarget struct {
	Key  string `json:"key"`
	Host string `json:"host"`
	Port int    `json:"port"`
	// Type 是探测方式:"icmp" 走 ICMP echo,"http" 走 HTTP(S) HEAD/GET,其余(含空)走 TCP connect。
	// 空=tcp 是为了兼容老主控下发的目标(它不带这个字段)。
	Type string `json:"type,omitempty"`
	// Target 是原始目标字符串(如 https://1.1.1.1 或 [2407:...]:567),HTTP 探测优先使用。
	Target string `json:"target,omitempty"`
	// IntervalSec 为单任务探测间隔(秒),<=0 时回落到全局 probe_ping_interval_ms。
	IntervalSec int `json:"interval_sec,omitempty"`
}

// ProbeLatencySample 是一次 ping 结果,上报给主控。
type ProbeLatencySample struct {
	Key       string `json:"key"`
	Success   bool   `json:"success"`
	LatencyMs int64  `json:"latency_ms"`
	// At 是**采样时刻**(unix 秒)。必须由 agent 打,不能让主控用收包时间代替:
	// 上报是搭 traffic tick(5s)的车走的,与 ping 周期不同频,用收包时间会把
	// 时间轴压缩成 5s 一格,ring 的有效覆盖窗口随之缩水。老 agent 不发这个字段,
	// 主控侧对 0 值回落到接收时刻。
	At int64 `json:"at,omitempty"`
}

const (
	probePingTimeout     = 3 * time.Second
	probePingConcurrency = 10 // 并发上限,防把 agent 网络打满
	probePingMaxTargets  = 60 // 目标数上限(与主控侧呼应)
)

var probeHTTPClient = &http.Client{
	Timeout: probePingTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Transport: &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   probePingTimeout,
		ResponseHeaderTimeout: probePingTimeout,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // latency probe only measures reachability/RTT
	},
}

// probeRegions 并发拨测一批目标,返回每个的延迟。并发受 probePingConcurrency 限流。
func probeRegions(targets []ProbePingTarget) []ProbeLatencySample {
	if len(targets) > probePingMaxTargets {
		targets = targets[:probePingMaxTargets]
	}
	out := make([]ProbeLatencySample, len(targets))
	at := time.Now().Unix() // 一轮共用一个采样时刻,便于主控按 (key, at) 去重
	sem := make(chan struct{}, probePingConcurrency)
	var wg sync.WaitGroup
	for i := range targets {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			s := pingOneTarget(targets[idx])
			s.At = at
			out[idx] = s
		}(i)
	}
	wg.Wait()
	return out
}

func pingOneTarget(t ProbePingTarget) ProbeLatencySample {
	typ := strings.ToLower(strings.TrimSpace(t.Type))
	if typ == "http" {
		return httpPingTarget(t)
	}
	// ICMP 目标:环境不支持(非 root 且 ping_group_range 没放开)时静默降级到 TCP,
	// 而不是把这个目标标成失败 —— 那会让面板显示成"目标不通",误导排查方向。
	if typ == "icmp" && icmpAvailable() {
		host := strings.Trim(strings.TrimSpace(t.Host), "[]")
		if host == "" {
			host = strings.Trim(strings.TrimSpace(t.Target), "[]")
		}
		rtt, err := icmpPing(host, probePingTimeout)
		if err != nil {
			return ProbeLatencySample{Key: t.Key, Success: false}
		}
		return ProbeLatencySample{Key: t.Key, Success: true, LatencyMs: rtt.Milliseconds()}
	}

	host := strings.Trim(strings.TrimSpace(t.Host), "[]")
	port := t.Port
	if host == "" && t.Target != "" {
		if h, p, err := net.SplitHostPort(strings.TrimSpace(t.Target)); err == nil {
			host = strings.Trim(h, "[]")
			if parsed, err := strconv.Atoi(p); err == nil && parsed > 0 {
				port = parsed
			}
		} else {
			host = strings.Trim(strings.TrimSpace(t.Target), "[]")
		}
	}
	if port <= 0 {
		port = 80
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, probePingTimeout)
	if err != nil {
		return ProbeLatencySample{Key: t.Key, Success: false}
	}
	_ = conn.Close()
	return ProbeLatencySample{Key: t.Key, Success: true, LatencyMs: time.Since(start).Milliseconds()}
}

func httpPingTarget(t ProbePingTarget) ProbeLatencySample {
	rawURL := strings.TrimSpace(t.Target)
	if rawURL == "" && t.Host != "" {
		scheme := "https"
		if t.Port == 80 {
			scheme = "http"
		}
		if t.Port > 0 && t.Port != 80 && t.Port != 443 {
			rawURL = scheme + "://" + net.JoinHostPort(strings.Trim(t.Host, "[]"), strconv.Itoa(t.Port))
		} else {
			rawURL = scheme + "://" + t.Host
		}
	}
	if rawURL == "" {
		return ProbeLatencySample{Key: t.Key, Success: false}
	}
	if !strings.HasPrefix(strings.ToLower(rawURL), "http://") && !strings.HasPrefix(strings.ToLower(rawURL), "https://") {
		rawURL = "https://" + rawURL
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return ProbeLatencySample{Key: t.Key, Success: false}
	}
	req.Header.Set("User-Agent", "RelayDock-Probe/1.0")
	start := time.Now()
	resp, err := probeHTTPClient.Do(req)
	if err != nil {
		return ProbeLatencySample{Key: t.Key, Success: false}
	}
	rtt := time.Since(start).Milliseconds()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return ProbeLatencySample{Key: t.Key, Success: true, LatencyMs: rtt}
}
