package agent

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// StreamingSample is one streaming-unlock result reported to the panel.
type StreamingSample struct {
	Service string `json:"service"`
	Stack   string `json:"stack"`  // "ipv4" | "ipv6"
	Status  string `json:"status"` // "unlocked" | "blocked" | "error"
	Region  string `json:"region,omitempty"`
	Detail  string `json:"detail,omitempty"`
	At      int64  `json:"at,omitempty"`
}

// StreamingServices is the curated service list the panel can enable.
var StreamingServices = []string{
	"netflix", "disney", "youtube", "chatgpt", "spotify",
	"tiktok", "max", "primevideo", "appletv", "bilibili",
}

const streamingTimeout = 10 * time.Second

func streamingClient(stack string) *http.Client {
	network := "tcp4"
	if stack == "ipv6" {
		network = "tcp6"
	}
	dialer := &net.Dialer{Timeout: streamingTimeout}
	return &http.Client{
		Timeout: streamingTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DisableKeepAlives:     true,
			TLSHandshakeTimeout:   streamingTimeout,
			ResponseHeaderTimeout: streamingTimeout,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
		},
	}
}

type streamResponse struct {
	status   int
	location string
	body     string
}

func streamGet(client *http.Client, url string) (*streamResponse, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	return &streamResponse{status: resp.StatusCode, location: resp.Header.Get("Location"), body: string(body)}, nil
}

var (
	reNetflixRegion = regexp.MustCompile(`netflix\.com/([a-z]{2})(?:[-/]|$)`)
	reGL            = regexp.MustCompile(`"GL":"([A-Z]{2})"`)
	reTraceLoc      = regexp.MustCompile(`(?m)^loc=([A-Z]{2})`)
	reSpotifyRegion = regexp.MustCompile(`spotify\.com/([a-z]{2})(?:[-/]|$)`)
	reTikTokRegion  = regexp.MustCompile(`"region":"([A-Z]{2})"`)
	reCDNNode       = regexp.MustCompile(`=> ([a-z0-9-]+)`)
)

func sample(service, stack, status, region, detail string) StreamingSample {
	return StreamingSample{Service: service, Stack: stack, Status: status, Region: region, Detail: detail}
}

// checkStreamingService runs one service check on one stack. Status is
// best-effort: transport failures are "error", explicit geo-blocks are
// "blocked", everything else that proves reachability is "unlocked".
func checkStreamingService(service, stack string) StreamingSample {
	client := streamingClient(stack)
	switch service {
	case "netflix":
		// 81280792 is a Netflix original available wherever Netflix operates;
		// a 404/"Oh no" page means the IP is rejected.
		resp, err := streamGet(client, "https://www.netflix.com/title/81280792")
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := reNetflixRegion.FindStringSubmatch(resp.location); m != nil {
			region = strings.ToUpper(m[1])
		} else if m := regexp.MustCompile(`"country":"([A-Z]{2})"`).FindStringSubmatch(resp.body); m != nil {
			region = m[1]
		}
		if resp.status == http.StatusNotFound || strings.Contains(resp.body, "page-404") {
			return sample(service, stack, "blocked", region, "")
		}
		if resp.status == http.StatusOK || (resp.status >= 300 && resp.status < 400) {
			return sample(service, stack, "unlocked", region, "")
		}
		return sample(service, stack, "error", region, http.StatusText(resp.status))
	case "disney":
		resp, err := streamGet(client, "https://www.disneyplus.com/")
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		if strings.Contains(resp.body, "not available in your region") || strings.Contains(resp.location, "preview") {
			return sample(service, stack, "blocked", "", "")
		}
		region := ""
		if m := regexp.MustCompile(`disneyplus\.com/([a-z]{2})(?:[-/]|$)`).FindStringSubmatch(resp.location); m != nil {
			region = strings.ToUpper(m[1])
		}
		if resp.status == http.StatusOK || (resp.status >= 300 && resp.status < 400) {
			return sample(service, stack, "unlocked", region, "")
		}
		return sample(service, stack, "error", region, http.StatusText(resp.status))
	case "youtube":
		resp, err := streamGet(client, "https://www.youtube.com/premium")
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := reGL.FindStringSubmatch(resp.body); m != nil {
			region = m[1]
		}
		detail := ""
		if cdn, err := streamGet(client, "https://redirector.googlevideo.com/report_mapping"); err == nil {
			if m := reCDNNode.FindStringSubmatch(cdn.body); m != nil {
				detail = "CDN " + m[1]
			}
		}
		if strings.Contains(resp.body, "Premium is not available") || strings.Contains(resp.body, "not available in your country") {
			return sample(service, stack, "blocked", region, detail)
		}
		if resp.status == http.StatusOK {
			return sample(service, stack, "unlocked", region, detail)
		}
		return sample(service, stack, "error", region, http.StatusText(resp.status))
	case "chatgpt":
		resp, err := streamGet(client, "https://chatgpt.com/cdn-cgi/trace")
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := reTraceLoc.FindStringSubmatch(resp.body); m != nil {
			region = m[1]
		}
		// Unsupported countries are listed by OpenAI; CN/HK/RU etc. get blocked.
		switch region {
		case "CN", "HK", "RU", "BY", "IR", "KP", "CU", "SY":
			return sample(service, stack, "blocked", region, "")
		}
		if region != "" {
			return sample(service, stack, "unlocked", region, "")
		}
		return sample(service, stack, "error", "", "no region")
	case "spotify":
		resp, err := streamGet(client, "https://www.spotify.com/")
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := reSpotifyRegion.FindStringSubmatch(resp.location); m != nil {
			region = strings.ToUpper(m[1])
		}
		if strings.Contains(resp.location, "not-available") {
			return sample(service, stack, "blocked", region, "")
		}
		if resp.status == http.StatusOK || (resp.status >= 300 && resp.status < 400) {
			return sample(service, stack, "unlocked", region, "")
		}
		return sample(service, stack, "error", region, http.StatusText(resp.status))
	case "tiktok":
		resp, err := streamGet(client, "https://www.tiktok.com/")
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := reTikTokRegion.FindStringSubmatch(resp.body); m != nil {
			region = m[1]
		}
		if resp.status == http.StatusForbidden || strings.Contains(resp.body, "not available in your country") {
			return sample(service, stack, "blocked", region, "")
		}
		if resp.status == http.StatusOK {
			return sample(service, stack, "unlocked", region, "")
		}
		return sample(service, stack, "error", region, http.StatusText(resp.status))
	case "max":
		resp, err := streamGet(client, "https://www.max.com/")
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		if strings.Contains(resp.location, "not-available") || strings.Contains(resp.body, "not available in your region") {
			return sample(service, stack, "blocked", "", "")
		}
		region := ""
		if m := regexp.MustCompile(`max\.com/([a-z]{2})(?:[-/]|$)`).FindStringSubmatch(resp.location); m != nil {
			region = strings.ToUpper(m[1])
		}
		if resp.status == http.StatusOK || (resp.status >= 300 && resp.status < 400) {
			return sample(service, stack, "unlocked", region, "")
		}
		return sample(service, stack, "error", region, http.StatusText(resp.status))
	case "primevideo":
		resp, err := streamGet(client, "https://www.primevideo.com/")
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := regexp.MustCompile(`primevideo\.com/(?:storefront/)?([a-z]{2})(?:[-/]|$)`).FindStringSubmatch(resp.location); m != nil {
			region = strings.ToUpper(m[1])
		}
		if resp.status == http.StatusOK || (resp.status >= 300 && resp.status < 400) {
			return sample(service, stack, "unlocked", region, "")
		}
		return sample(service, stack, "error", region, http.StatusText(resp.status))
	case "appletv":
		resp, err := streamGet(client, "https://tv.apple.com/")
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := regexp.MustCompile(`tv\.apple\.com/([a-z]{2})(?:[-/]|$)`).FindStringSubmatch(resp.location); m != nil {
			region = strings.ToUpper(m[1])
		}
		if resp.status == http.StatusOK || (resp.status >= 300 && resp.status < 400) {
			return sample(service, stack, "unlocked", region, "")
		}
		return sample(service, stack, "error", region, http.StatusText(resp.status))
	case "bilibili":
		// Zone API returns the detected country for mainland/HK/TW checks.
		resp, err := streamGet(client, "https://api.bilibili.com/x/web-interface/zone")
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := regexp.MustCompile(`"country":"([^"]+)"`).FindStringSubmatch(resp.body); m != nil {
			region = m[1]
		}
		if resp.status == http.StatusOK && strings.Contains(resp.body, `"code":0`) {
			return sample(service, stack, "unlocked", region, "")
		}
		return sample(service, stack, "error", region, http.StatusText(resp.status))
	}
	return sample(service, stack, "error", "", "unknown service")
}

func errText(err error) string {
	text := err.Error()
	if len(text) > 120 {
		text = text[:120]
	}
	return text
}

// runStreamingChecks checks every enabled service on both stacks. A stack
// with no connectivity yields error samples, which the panel renders as
// unavailable rather than blocked.
func runStreamingChecks(services []string) []StreamingSample {
	at := time.Now().Unix()
	var mu sync.Mutex
	var out []StreamingSample
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for _, service := range services {
		for _, stack := range []string{"ipv4", "ipv6"} {
			wg.Add(1)
			go func(service, stack string) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				s := checkStreamingService(service, stack)
				s.At = at
				mu.Lock()
				out = append(out, s)
				mu.Unlock()
			}(service, stack)
		}
	}
	wg.Wait()
	return out
}
