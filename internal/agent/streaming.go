package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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
	Status  string `json:"status"` // "unlocked" | "originals" | "blocked" | "error"
	Region  string `json:"region,omitempty"`
	Detail  string `json:"detail,omitempty"`
	At      int64  `json:"at,omitempty"`
}

// StreamingServices is the curated service list the panel can enable.
var StreamingServices = []string{
	"netflix", "disney", "youtube", "chatgpt", "spotify",
	"tiktok", "max", "primevideo", "appletv", "bilibili",
}

const (
	streamingTimeout     = 10 * time.Second
	streamingMaxRedirect = 6
	disneyPublicToken    = "ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
)

// Package-level endpoint vars allow deterministic unit testing with httptest.Server.
var (
	streamingURLs = struct {
		netflixFull   string
		netflixOrig   string
		netflixLogin  string
		disneyGraphQL string
		disneyHome    string
		youtubePrem   string
		youtubeCDN    string
		chatgptTrace  string
		spotifyPrem   string
		tiktokHome    string
		hbomaxHome    string
		primeVideo    string
		appleTVAPI    string
		appleGeo      string
		bilibiliZone  string
	}{
		netflixFull:   "https://www.netflix.com/title/70143836",
		netflixOrig:   "https://www.netflix.com/title/80018499",
		netflixLogin:  "https://www.netflix.com/login",
		disneyGraphQL: "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql",
		disneyHome:    "https://www.disneyplus.com/",
		youtubePrem:   "https://www.youtube.com/premium",
		youtubeCDN:    "https://redirector.googlevideo.com/report_mapping",
		chatgptTrace:  "https://chatgpt.com/cdn-cgi/trace",
		spotifyPrem:   "https://www.spotify.com/premium/",
		tiktokHome:    "https://www.tiktok.com/",
		hbomaxHome:    "https://www.hbomax.com/",
		primeVideo:    "https://www.primevideo.com/",
		appleTVAPI:    "https://tv.apple.com/api/uts/v3/shelves/uts.col.UpNext?caller=web&locale=en-US&pfm=web&sf=143441&utscf=OjAAAAEAAAAAAA~&utsk=0&v=68",
		appleGeo:      "https://gspe1-ssl.ls.apple.com/pep/gcc",
		bilibiliZone:  "https://api.bilibili.com/x/web-interface/zone",
	}
)

// NormalizeStreamingStackMode returns "dual", "ipv4", or "ipv6".
func NormalizeStreamingStackMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "ipv4", "v4":
		return "ipv4"
	case "ipv6", "v6":
		return "ipv6"
	default:
		return "dual"
	}
}

func streamingClient(stack string) *http.Client {
	network := "tcp4"
	if stack == "ipv6" {
		network = "tcp6"
	}
	dialer := &net.Dialer{Timeout: streamingTimeout}
	return &http.Client{
		Timeout: streamingTimeout,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) >= streamingMaxRedirect {
				return errors.New("stopped after too many redirects")
			}
			return nil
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
	finalURL string
	cookies  map[string]string
	body     string
}

func (r *streamResponse) urlHint() string {
	if r == nil {
		return ""
	}
	if r.finalURL != "" {
		return r.finalURL
	}
	return r.location
}

const defaultStreamUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func streamDo(client *http.Client, method, rawURL, contentType string, payload []byte, extraHeaders map[string]string) (*streamResponse, error) {
	cookies := map[string]string{}
	// Clone CheckRedirect to capture cookies & Location from every hop in the redirect chain.
	cloned := *client
	origCheck := client.CheckRedirect
	var lastLocation string
	cloned.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.Response != nil {
			if loc := req.Response.Header.Get("Location"); loc != "" {
				lastLocation = loc
			}
			for _, ck := range req.Response.Cookies() {
				cookies[ck.Name] = ck.Value
			}
		}
		if origCheck != nil {
			return origCheck(req, via)
		}
		if len(via) >= streamingMaxRedirect {
			return errors.New("stopped after too many redirects")
		}
		return nil
	}

	var bodyReader io.Reader
	if len(payload) > 0 {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequest(method, rawURL, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", defaultStreamUA)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := cloned.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	for _, ck := range resp.Cookies() {
		cookies[ck.Name] = ck.Value
	}
	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		loc = lastLocation
	}
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	return &streamResponse{
		status:   resp.StatusCode,
		location: loc,
		finalURL: finalURL,
		cookies:  cookies,
		body:     string(data),
	}, nil
}

func streamGet(client *http.Client, url string) (*streamResponse, error) {
	return streamDo(client, http.MethodGet, url, "", nil, nil)
}

var (
	reISOCode          = regexp.MustCompile(`^[A-Z]{2}$`)
	reNetflixRegion    = regexp.MustCompile(`netflix\.com/([a-z]{2})(?:[-/]|$)`)
	reNetflixCountry   = regexp.MustCompile(`"country"\s*:\s*"([A-Z]{2})"`)
	reNetflixReqCtry   = regexp.MustCompile(`"requestCountry"\s*:\s*\{\s*"id"\s*:\s*"([A-Z]{2})"`)
	reDisneyRegion     = regexp.MustCompile(`disneyplus\.com/([a-z]{2})(?:[-/]|$)`)
	reGL               = regexp.MustCompile(`"GL"\s*:\s*"([A-Z]{2})"`)
	reTraceLoc         = regexp.MustCompile(`(?m)^loc=([A-Z]{2})`)
	reSpotifyRegion    = regexp.MustCompile(`spotify\.com/([a-z]{2})(?:[-/]|$)`)
	reTikTokRegion     = regexp.MustCompile(`"(?:region|storeRegion)"\s*:\s*"([A-Z]{2})"`)
	reTikTokAboutRoute = regexp.MustCompile(`routes/([a-z]{2})\.about`)
	reMaxRegion        = regexp.MustCompile(`(?:hbomax|max)\.com/([a-z]{2})(?:[-/]|$)`)
	rePrimeTerritory   = regexp.MustCompile(`"currentTerritory"\s*:\s*"([A-Z]{2})"`)
	rePrimeURLRegion   = regexp.MustCompile(`primevideo\.com/(?:storefront/)?([a-z]{2})(?:[-/]|$)`)
	reBilibiliCountry  = regexp.MustCompile(`"country"\s*:\s*"([^"]+)"`)
	reCDNNode          = regexp.MustCompile(`=> ([a-z0-9-]+)`)
)

func extractNetflixRegion(resp *streamResponse) string {
	if resp == nil {
		return ""
	}
	for _, candidate := range []string{resp.urlHint(), resp.location} {
		if m := reNetflixRegion.FindStringSubmatch(candidate); m != nil {
			return strings.ToUpper(m[1])
		}
	}
	if m := reNetflixReqCtry.FindStringSubmatch(resp.body); m != nil {
		return m[1]
	}
	if m := reNetflixCountry.FindStringSubmatch(resp.body); m != nil {
		return m[1]
	}
	return ""
}

func netflixPageUnavailable(resp *streamResponse) bool {
	if resp == nil {
		return true
	}
	if resp.status == http.StatusNotFound || resp.status == http.StatusGone {
		return true
	}
	return strings.Contains(resp.body, "page-404") || strings.Contains(resp.body, "not available in your country")
}

func sample(service, stack, status, region, detail string) StreamingSample {
	return StreamingSample{Service: service, Stack: stack, Status: status, Region: region, Detail: detail}
}

func checkNetflix(client *http.Client, stack string) StreamingSample {
	// Step 1: check a licensed non-original title (Breaking Bad) to detect FULL unlock.
	fullResp, err := streamGet(client, streamingURLs.netflixFull)
	if err != nil {
		return sample("netflix", stack, "error", "", errText(err))
	}
	region := extractNetflixRegion(fullResp)
	if fullResp.status == http.StatusOK && !netflixPageUnavailable(fullResp) {
		if region == "" {
			if loginResp, lErr := streamGet(client, streamingURLs.netflixLogin); lErr == nil {
				region = extractNetflixRegion(loginResp)
			}
		}
		return sample("netflix", stack, "unlocked", region, "full")
	}

	// Step 2: check a Netflix Original (Test Patterns) to distinguish ORIGINALS-ONLY vs BLOCKED.
	origResp, err := streamGet(client, streamingURLs.netflixOrig)
	if err != nil {
		return sample("netflix", stack, "error", region, errText(err))
	}
	if region == "" {
		region = extractNetflixRegion(origResp)
	}
	if origResp.status == http.StatusOK && !netflixPageUnavailable(origResp) {
		if region == "" {
			if loginResp, lErr := streamGet(client, streamingURLs.netflixLogin); lErr == nil {
				region = extractNetflixRegion(loginResp)
			}
		}
		return sample("netflix", stack, "originals", region, "originals")
	}
	if netflixPageUnavailable(fullResp) || netflixPageUnavailable(origResp) {
		return sample("netflix", stack, "blocked", region, "")
	}
	return sample("netflix", stack, "error", region, http.StatusText(fullResp.status))
}

func checkDisney(client *http.Client, stack string) StreamingSample {
	payload, _ := json.Marshal(map[string]any{
		"query":         "mutation registerDevice($input: RegisterDeviceInput!) { registerDevice(registerDevice: $input) { grant { grantType assertion } } }",
		"operationName": "registerDevice",
		"variables": map[string]any{
			"input": map[string]any{
				"deviceFamily":       "browser",
				"applicationRuntime": "chrome",
				"deviceProfile":      "windows",
				"deviceLanguage":     "en-US",
				"attributes": map[string]any{
					"operatingSystem":        "Windows",
					"operatingSystemVersion": "10.0",
				},
			},
		},
	})
	gqlResp, err := streamDo(client, http.MethodPost, streamingURLs.disneyGraphQL, "application/json", payload, map[string]string{
		"Authorization": "Bearer " + disneyPublicToken,
	})
	if err == nil && gqlResp.status == http.StatusOK {
		var parsed struct {
			Extensions struct {
				SDK struct {
					Session struct {
						InSupportedLocation bool `json:"inSupportedLocation"`
						Location            struct {
							CountryCode string `json:"countryCode"`
						} `json:"location"`
					} `json:"session"`
				} `json:"sdk"`
			} `json:"extensions"`
		}
		if json.Unmarshal([]byte(gqlResp.body), &parsed) == nil {
			region := strings.ToUpper(strings.TrimSpace(parsed.Extensions.SDK.Session.Location.CountryCode))
			if reISOCode.MatchString(region) {
				if parsed.Extensions.SDK.Session.InSupportedLocation {
					return sample("disney", stack, "unlocked", region, "bamgrid")
				}
				return sample("disney", stack, "blocked", region, "unsupported region")
			}
		}
	}

	// Fallback to web landing page if BAMGrid API is unreachable.
	resp, wErr := streamGet(client, streamingURLs.disneyHome)
	if wErr != nil {
		if err != nil {
			return sample("disney", stack, "error", "", errText(err))
		}
		return sample("disney", stack, "error", "", errText(wErr))
	}
	if strings.Contains(resp.body, "not available in your region") || strings.Contains(resp.urlHint(), "preview") {
		return sample("disney", stack, "blocked", "", "")
	}
	region := ""
	if m := reDisneyRegion.FindStringSubmatch(resp.urlHint()); m != nil {
		region = strings.ToUpper(m[1])
	}
	if resp.status == http.StatusOK || (resp.status >= 300 && resp.status < 400) {
		return sample("disney", stack, "unlocked", region, "")
	}
	return sample("disney", stack, "error", region, http.StatusText(resp.status))
}

func checkTikTok(client *http.Client, stack string) StreamingSample {
	resp, err := streamGet(client, streamingURLs.tiktokHome)
	if err != nil {
		return sample("tiktok", stack, "error", "", errText(err))
	}
	urlHint := strings.ToLower(resp.urlHint())
	if strings.Contains(urlHint, "/about") || strings.Contains(resp.body, "hknotfound-page") {
		region := ""
		if strings.Contains(resp.body, "hknotfound-page") || strings.Contains(resp.body, "routes/hk.about") {
			region = "HK"
		} else if m := reTikTokAboutRoute.FindStringSubmatch(resp.body); m != nil {
			region = strings.ToUpper(m[1])
		}
		detail := "region unsupported"
		if region == "HK" {
			detail = "HK unsupported"
		}
		return sample("tiktok", stack, "blocked", region, detail)
	}
	region := ""
	if m := reTikTokRegion.FindStringSubmatch(resp.body); m != nil {
		region = m[1]
	}
	if resp.status == http.StatusForbidden || strings.Contains(strings.ToLower(resp.body), "not available in your country") {
		return sample("tiktok", stack, "blocked", region, "")
	}
	if resp.status == http.StatusOK {
		return sample("tiktok", stack, "unlocked", region, "")
	}
	return sample("tiktok", stack, "error", region, http.StatusText(resp.status))
}

func checkMax(client *http.Client, stack string) StreamingSample {
	resp, err := streamGet(client, streamingURLs.hbomaxHome)
	if err != nil {
		return sample("max", stack, "error", "", errText(err))
	}
	region := ""
	if code := strings.ToUpper(strings.TrimSpace(resp.cookies["countryCode"])); reISOCode.MatchString(code) {
		region = code
	} else if m := reMaxRegion.FindStringSubmatch(resp.urlHint()); m != nil {
		region = strings.ToUpper(m[1])
	}
	lowerBody := strings.ToLower(resp.body)
	if strings.Contains(resp.urlHint(), "not-available") ||
		strings.Contains(lowerBody, "not available in your region") ||
		strings.Contains(lowerBody, "isn't available in your region") ||
		region == "CN" {
		return sample("max", stack, "blocked", region, "")
	}
	if resp.status == http.StatusOK || (resp.status >= 300 && resp.status < 400) {
		return sample("max", stack, "unlocked", region, "")
	}
	return sample("max", stack, "error", region, http.StatusText(resp.status))
}

func checkPrimeVideo(client *http.Client, stack string) StreamingSample {
	resp, err := streamGet(client, streamingURLs.primeVideo)
	if err != nil {
		return sample("primevideo", stack, "error", "", errText(err))
	}
	region := ""
	if m := rePrimeTerritory.FindStringSubmatch(resp.body); m != nil {
		region = m[1]
	} else if m := rePrimeURLRegion.FindStringSubmatch(resp.urlHint()); m != nil {
		region = strings.ToUpper(m[1])
	}
	lowerBody := strings.ToLower(resp.body)
	if strings.Contains(lowerBody, "service is not available") || strings.Contains(lowerBody, "not available in your location") {
		return sample("primevideo", stack, "blocked", region, "")
	}
	if resp.status == http.StatusOK {
		return sample("primevideo", stack, "unlocked", region, "")
	}
	return sample("primevideo", stack, "error", region, http.StatusText(resp.status))
}

func checkAppleTV(client *http.Client, stack string) StreamingSample {
	apiResp, err := streamGet(client, streamingURLs.appleTVAPI)
	if err != nil {
		return sample("appletv", stack, "error", "", errText(err))
	}
	region := ""
	if geoResp, gErr := streamGet(client, streamingURLs.appleGeo); gErr == nil && geoResp.status == http.StatusOK {
		code := strings.ToUpper(strings.TrimSpace(geoResp.body))
		if reISOCode.MatchString(code) {
			region = code
		}
	}
	if apiResp.status == http.StatusForbidden || apiResp.status == http.StatusUnavailableForLegalReasons {
		return sample("appletv", stack, "blocked", region, "")
	}
	if apiResp.status == http.StatusOK {
		// On split-routing proxy routers, gspe1-ssl may return CN direct while
		// tv.apple.com API itself succeeds via proxy — avoid stamping a bogus CN flag.
		if region == "CN" {
			region = ""
		}
		return sample("appletv", stack, "unlocked", region, "")
	}
	return sample("appletv", stack, "error", region, http.StatusText(apiResp.status))
}

// checkStreamingService runs one service check on one stack.
func checkStreamingService(service, stack string) StreamingSample {
	client := streamingClient(stack)
	switch service {
	case "netflix":
		return checkNetflix(client, stack)
	case "disney":
		return checkDisney(client, stack)
	case "youtube":
		resp, err := streamGet(client, streamingURLs.youtubePrem)
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := reGL.FindStringSubmatch(resp.body); m != nil {
			region = m[1]
		}
		detail := ""
		if cdn, err := streamGet(client, streamingURLs.youtubeCDN); err == nil {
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
		resp, err := streamGet(client, streamingURLs.chatgptTrace)
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := reTraceLoc.FindStringSubmatch(resp.body); m != nil {
			region = m[1]
		}
		switch region {
		case "CN", "HK", "RU", "BY", "IR", "KP", "CU", "SY":
			return sample(service, stack, "blocked", region, "")
		}
		if region != "" {
			return sample(service, stack, "unlocked", region, "")
		}
		return sample(service, stack, "error", "", "no region")
	case "spotify":
		resp, err := streamGet(client, streamingURLs.spotifyPrem)
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := reSpotifyRegion.FindStringSubmatch(resp.urlHint()); m != nil {
			region = strings.ToUpper(m[1])
		}
		if strings.Contains(resp.urlHint(), "not-available") || strings.Contains(resp.body, "not available in your country") {
			return sample(service, stack, "blocked", region, "")
		}
		if resp.status == http.StatusOK || (resp.status >= 300 && resp.status < 400) {
			return sample(service, stack, "unlocked", region, "")
		}
		return sample(service, stack, "error", region, http.StatusText(resp.status))
	case "tiktok":
		return checkTikTok(client, stack)
	case "max":
		return checkMax(client, stack)
	case "primevideo":
		return checkPrimeVideo(client, stack)
	case "appletv":
		return checkAppleTV(client, stack)
	case "bilibili":
		resp, err := streamGet(client, streamingURLs.bilibiliZone)
		if err != nil {
			return sample(service, stack, "error", "", errText(err))
		}
		region := ""
		if m := reBilibiliCountry.FindStringSubmatch(resp.body); m != nil {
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

func streamingStacksForMode(stackMode string) []string {
	switch NormalizeStreamingStackMode(stackMode) {
	case "ipv4":
		return []string{"ipv4"}
	case "ipv6":
		return []string{"ipv6"}
	default:
		return []string{"ipv4", "ipv6"}
	}
}

// runStreamingChecks checks every enabled service on the configured stack(s).
// A stack with no connectivity yields error samples, which the panel renders as
// unavailable rather than blocked.
func runStreamingChecks(services []string, stackMode string) []StreamingSample {
	stacks := streamingStacksForMode(stackMode)
	at := time.Now().Unix()
	var mu sync.Mutex
	var out []StreamingSample
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for _, service := range services {
		for _, stack := range stacks {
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
