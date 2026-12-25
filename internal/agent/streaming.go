package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// StreamingSample is one streaming-unlock result reported to the panel.
type StreamingSample struct {
	Service string `json:"service"`
	Stack   string `json:"stack"`  // "ipv4" | "ipv6"
	Status  string `json:"status"` // "unlocked" | "originals" | "blocked" | "unsupported" | "error"
	Region  string `json:"region,omitempty"`
	Detail  string `json:"detail,omitempty"`
	At      int64  `json:"at,omitempty"`
}

// StreamingServices is the curated service list the panel can enable.
var StreamingServices = []string{
	"netflix", "disney", "youtube", "chatgpt", "spotify",
	"tiktok", "max", "primevideo", "appletv", "bilibili", "meta", "gemini",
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
		netflixFull2  string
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
		appleApps     string
		appleGeo      string
		appleMusic    string
		bilibiliZone  string
		metaFacebook  string
		metaWhatsApp  string
		geminiBatch   string
		geminiApp     string
	}{
		netflixFull:   "https://www.netflix.com/title/70143836",
		netflixFull2:  "https://www.netflix.com/title/81280792",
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
		appleApps:     "https://apps.apple.com/",
		appleGeo:      "https://gspe1-ssl.ls.apple.com/pep/gcc",
		appleMusic:    "https://music.apple.com/",
		bilibiliZone:  "https://api.bilibili.com/x/web-interface/zone",
		metaFacebook:  "https://www.facebook.com/business/",
		metaWhatsApp:  "https://www.whatsapp.com/",
		geminiBatch:   "https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=K4WWud&hl=en",
		geminiApp:     "https://gemini.google.com/app?hl=en",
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
	headers  map[string]string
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
	headers := map[string]string{}
	for _, key := range []string{"physical-location", "x-tt-store-region", "store-country-code", "x-country-code"} {
		if val := strings.TrimSpace(resp.Header.Get(key)); val != "" {
			headers[key] = val
		}
	}
	// Netflix title pages are ~1 MB; allow up to 2 MB so soft-404 markers are never truncated.
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return &streamResponse{
		status:   resp.StatusCode,
		location: loc,
		finalURL: finalURL,
		headers:  headers,
		cookies:  cookies,
		body:     string(data),
	}, nil
}

func streamGet(client *http.Client, url string) (*streamResponse, error) {
	return streamDo(client, http.MethodGet, url, "", nil, nil)
}

var (
	reISOCode            = regexp.MustCompile(`^[A-Z]{2}$`)
	reNetflixRegion      = regexp.MustCompile(`netflix\.com/([a-z]{2})(?:[-/]|$)`)
	reNetflixCountry     = regexp.MustCompile(`"country"\s*:\s*"([A-Z]{2})"`)
	reNetflixReqCtry     = regexp.MustCompile(`"requestCountry"\s*:\s*\{\s*"id"\s*:\s*"([A-Z]{2})"`)
	reDisneyRegion       = regexp.MustCompile(`disneyplus\.com/([a-z]{2})(?:[-/]|$)`)
	reDisneyCountry      = regexp.MustCompile(`"(?:countryCode|physicalLocation)"\s*:\s*"([A-Za-z]{2})"`)
	reGL                 = regexp.MustCompile(`"GL"\s*:\s*"([A-Z]{2})"`)
	reTraceLoc           = regexp.MustCompile(`(?m)^loc=([A-Z]{2})`)
	reSpotifyRegion      = regexp.MustCompile(`spotify\.com/([a-z]{2})(?:[-/]|$)`)
	reTikTokRegion       = regexp.MustCompile(`(?i)"(?:region|storeRegion|store_region|storeCountryCode|store_country_code)"\s*:\s*"([a-z]{2})"`)
	reTikTokAboutRoute   = regexp.MustCompile(`routes/([a-z]{2})\.about`)
	reMaxRegion          = regexp.MustCompile(`(?:hbomax|max)\.com/([a-z]{2})(?:[-/]|$)`)
	rePrimeTerritory     = regexp.MustCompile(`"(?:currentTerritory|territory|countryCode)"\s*:\s*"([A-Z]{2})"`)
	rePrimeURLRegion     = regexp.MustCompile(`primevideo\.com/(?:storefront/)?([a-z]{2})(?:[-/]|$)`)
	reBilibiliCountry    = regexp.MustCompile(`"country"\s*:\s*"([^"]+)"`)
	reAppleMusicRegion   = regexp.MustCompile(`(?:music\.apple\.com|^)/([a-z]{2})(?:/|$)`)
	reCDNNode            = regexp.MustCompile(`=> ([a-z0-9-]+)`)
	reMetaFacebookRegion = regexp.MustCompile(`"country":"([A-Z]{2})","salesRegion"`)
	reMetaWhatsAppRegion = regexp.MustCompile(`"?ipCountry"?:"([A-Z]{2})"`)
	reGeminiSWML         = regexp.MustCompile(`\[\[\\"([^\\"]+)\\",\\"SWML_DESCRIPTION`)
	reGeminiSWMLPlain    = regexp.MustCompile(`\[\["([^"]+)","SWML_DESCRIPTION"`)
	reGeminiISO3         = regexp.MustCompile(`,2,1,200,"([A-Z]{3})"`)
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
	if resp.status == http.StatusNotFound || resp.status == http.StatusGone || resp.status == http.StatusForbidden {
		return true
	}
	lowerURL := strings.ToLower(resp.urlHint())
	if strings.Contains(lowerURL, "/notfound") || strings.Contains(lowerURL, "/error") {
		return true
	}
	lowerBody := strings.ToLower(resp.body)
	return strings.Contains(lowerBody, "page-404") ||
		strings.Contains(lowerBody, "nses-404") ||
		strings.Contains(lowerBody, "not available in your country") ||
		strings.Contains(lowerBody, "currently isn't available") ||
		strings.Contains(lowerBody, "oh no!")
}

func netflixTitleStatusLabel(resp *streamResponse, err error) string {
	if err != nil {
		return "err"
	}
	if resp == nil {
		return "nil"
	}
	if netflixPageUnavailable(resp) {
		if resp.status == http.StatusOK {
			return "soft404"
		}
		return http.StatusText(resp.status)
	}
	return "ok"
}

func sample(service, stack, status, region, detail string) StreamingSample {
	return StreamingSample{Service: service, Stack: stack, Status: status, Region: region, Detail: detail}
}

func checkNetflix(client *http.Client, stack string) StreamingSample {
	// Cross-check TWO licensed non-original titles (70143836 Breaking Bad & 81280792 LEGO Ninjago)
	// so Originals-only IPs that happen to return HTTP 200 on one title are still caught accurately.
	full1, err1 := streamGet(client, streamingURLs.netflixFull)
	full2, err2 := streamGet(client, streamingURLs.netflixFull2)
	if err1 != nil && err2 != nil {
		return sample("netflix", stack, "error", "", errText(err1))
	}
	region := extractNetflixRegion(full1)
	if region == "" {
		region = extractNetflixRegion(full2)
	}
	ok1 := err1 == nil && full1.status == http.StatusOK && !netflixPageUnavailable(full1)
	ok2 := err2 == nil && full2.status == http.StatusOK && !netflixPageUnavailable(full2)
	if ok1 && ok2 {
		if region == "" {
			if loginResp, lErr := streamGet(client, streamingURLs.netflixLogin); lErr == nil {
				region = extractNetflixRegion(loginResp)
			}
		}
		return sample("netflix", stack, "unlocked", region, "full (70143836,81280792)")
	}

	detail := "70143836=" + netflixTitleStatusLabel(full1, err1) + ",81280792=" + netflixTitleStatusLabel(full2, err2)

	// Step 2: check a Netflix Original (Test Patterns) to distinguish ORIGINALS-ONLY vs BLOCKED.
	origResp, origErr := streamGet(client, streamingURLs.netflixOrig)
	if origErr != nil {
		return sample("netflix", stack, "error", region, detail+";orig="+errText(origErr))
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
		return sample("netflix", stack, "originals", region, "originals ("+detail+")")
	}
	if netflixPageUnavailable(full1) || netflixPageUnavailable(full2) || netflixPageUnavailable(origResp) {
		return sample("netflix", stack, "blocked", region, detail)
	}
	return sample("netflix", stack, "error", region, detail)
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
	var (
		gqlResp *streamResponse
		err     error
	)
	for attempt := 0; attempt < 2; attempt++ {
		gqlResp, err = streamDo(client, http.MethodPost, streamingURLs.disneyGraphQL, "application/json", payload, map[string]string{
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
	}

	// Fallback to web landing page if BAMGrid API is unreachable or missing location.
	fallbackReason := "bamgrid unavailable"
	if err != nil {
		fallbackReason = "bamgrid: " + errText(err)
	} else if gqlResp != nil && gqlResp.status != http.StatusOK {
		fallbackReason = "bamgrid HTTP " + http.StatusText(gqlResp.status)
	}
	resp, wErr := streamGet(client, streamingURLs.disneyHome)
	if wErr != nil {
		if err != nil {
			return sample("disney", stack, "error", "", errText(err))
		}
		return sample("disney", stack, "error", "", errText(wErr))
	}
	if strings.Contains(resp.body, "not available in your region") || strings.Contains(resp.urlHint(), "preview") {
		return sample("disney", stack, "blocked", "", fallbackReason)
	}
	region := ""
	if phys := strings.ToUpper(strings.TrimSpace(resp.headers["physical-location"])); reISOCode.MatchString(phys) {
		region = phys
	} else if m := reDisneyRegion.FindStringSubmatch(resp.urlHint()); m != nil {
		region = strings.ToUpper(m[1])
	} else if m := reDisneyCountry.FindStringSubmatch(resp.body); m != nil {
		code := strings.ToUpper(m[1])
		if reISOCode.MatchString(code) {
			region = code
		}
	}
	if resp.status == http.StatusOK || (resp.status >= 300 && resp.status < 400) {
		detail := fallbackReason
		if region != "" && resp.headers["physical-location"] != "" {
			detail = "web physical-location (" + fallbackReason + ")"
		}
		return sample("disney", stack, "unlocked", region, detail)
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
	for _, candidate := range []string{
		resp.headers["x-tt-store-region"],
		resp.headers["store-country-code"],
		resp.cookies["store-country-code"],
		resp.cookies["store-region"],
	} {
		if code := strings.ToUpper(strings.TrimSpace(candidate)); reISOCode.MatchString(code) {
			region = code
			break
		}
	}
	if region == "" {
		if m := reTikTokRegion.FindStringSubmatch(resp.body); m != nil {
			code := strings.ToUpper(m[1])
			if reISOCode.MatchString(code) {
				region = code
			}
		}
	}
	if region == "" && resp.status == http.StatusOK {
		// Fallback to /explore when the homepage omits region JSON.
		if expResp, expErr := streamGet(client, strings.TrimRight(streamingURLs.tiktokHome, "/")+"/explore"); expErr == nil {
			for _, candidate := range []string{
				expResp.headers["x-tt-store-region"],
				expResp.headers["store-country-code"],
				expResp.cookies["store-country-code"],
				expResp.cookies["store-region"],
			} {
				if code := strings.ToUpper(strings.TrimSpace(candidate)); reISOCode.MatchString(code) {
					region = code
					break
				}
			}
			if region == "" {
				if m := reTikTokRegion.FindStringSubmatch(expResp.body); m != nil {
					code := strings.ToUpper(m[1])
					if reISOCode.MatchString(code) {
						region = code
					}
				}
			}
		}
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

	// Prefer apps.apple.com `geo` cookie first because split-routed routers often send
	// gspe1-ssl.ls.apple.com direct (CN) while proxying apps/tv.apple.com via HK/JP/US.
	region := ""
	detail := ""
	if appsResp, aErr := streamGet(client, streamingURLs.appleApps); aErr == nil {
		code := strings.ToUpper(strings.TrimSpace(appsResp.cookies["geo"]))
		if reISOCode.MatchString(code) && code != "CN" {
			region = code
			detail = "apps-geo"
		}
	}
	if region == "" {
		if geoResp, gErr := streamGet(client, streamingURLs.appleGeo); gErr == nil && geoResp.status == http.StatusOK {
			code := strings.ToUpper(strings.TrimSpace(geoResp.body))
			if reISOCode.MatchString(code) && code != "CN" {
				region = code
				detail = "pep-gcc"
			}
		}
	}
	if region == "" {
		if mResp, mErr := streamGet(client, streamingURLs.appleMusic); mErr == nil {
			for _, candidate := range []string{mResp.urlHint(), mResp.location} {
				if m := reAppleMusicRegion.FindStringSubmatch(strings.ToLower(candidate)); m != nil {
					code := strings.ToUpper(m[1])
					if reISOCode.MatchString(code) && code != "CN" {
						region = code
						detail = "music-loc"
						break
					}
				}
			}
		}
	}

	if apiResp.status == http.StatusForbidden || apiResp.status == http.StatusUnavailableForLegalReasons {
		return sample("appletv", stack, "blocked", region, detail)
	}
	if apiResp.status == http.StatusOK {
		return sample("appletv", stack, "unlocked", region, detail)
	}
	return sample("appletv", stack, "error", region, http.StatusText(apiResp.status))
}

// streamingLookupIP resolves host for network ("ip4" or "ip6"). It is a
// package-level var so tests can inject deterministic DNS answers.
var streamingLookupIP = func(ctx context.Context, network, host string) ([]net.IP, error) {
	return net.DefaultResolver.LookupIP(ctx, network, host)
}

// streamingPrimaryURL returns the service's primary endpoint, whose host
// decides whether the service can be probed over IPv6 at all. It returns ""
// for an unknown service.
func streamingPrimaryURL(service string) string {
	switch service {
	case "netflix":
		return streamingURLs.netflixFull
	case "disney":
		return streamingURLs.disneyGraphQL
	case "youtube":
		return streamingURLs.youtubePrem
	case "chatgpt":
		return streamingURLs.chatgptTrace
	case "spotify":
		return streamingURLs.spotifyPrem
	case "tiktok":
		return streamingURLs.tiktokHome
	case "max":
		return streamingURLs.hbomaxHome
	case "primevideo":
		return streamingURLs.primeVideo
	case "appletv":
		return streamingURLs.appleTVAPI
	case "bilibili":
		return streamingURLs.bilibiliZone
	case "gemini":
		return streamingURLs.geminiApp
	}
	return ""
}

func isDNSNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// streamingIPv6Precheck gates an IPv6-stack probe on the service's primary
// endpoint actually publishing an AAAA record. Some services are IPv4-only;
// probing them over tcp6 can only fail at dial time, which the panel would
// render as a misleading error, so they are reported as "unsupported"
// instead and no request is sent. It returns nil when the probe may proceed
// (AAAA present, or the endpoint is an IPv6 literal). Genuine DNS failures
// (timeouts, NXDOMAIN, resolver errors) keep the "error" status.
func streamingIPv6Precheck(service, stack string) *StreamingSample {
	rawURL := streamingPrimaryURL(service)
	if rawURL == "" {
		return nil // unknown service; let the switch below report it
	}
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		s := sample(service, stack, "error", "", "invalid endpoint URL: "+rawURL)
		return &s
	}
	host := parsed.Hostname()
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() != nil {
			s := sample(service, stack, "unsupported", "", fmt.Sprintf("%s has no IPv6 (AAAA) record", host))
			return &s
		}
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), streamingTimeout)
	defer cancel()

	ips6, err6 := streamingLookupIP(ctx, "ip6", host)
	if err6 == nil {
		for _, ip := range ips6 {
			if ip.To4() == nil && ip.To16() != nil {
				return nil
			}
		}
	} else if !isDNSNotFound(err6) {
		s := sample(service, stack, "error", "", errText(err6))
		return &s
	}

	// No AAAA answer (empty result or NODATA-style not-found). Only call it
	// unsupported when the host demonstrably exists on IPv4; otherwise this
	// is a DNS failure, not an IPv4-only service.
	ips4, err4 := streamingLookupIP(ctx, "ip4", host)
	if err4 == nil {
		for _, ip := range ips4 {
			if ip.To4() != nil {
				s := sample(service, stack, "unsupported", "", fmt.Sprintf("%s has no IPv6 (AAAA) record", host))
				return &s
			}
		}
		s := sample(service, stack, "error", "", fmt.Sprintf("no DNS records for %s", host))
		return &s
	}
	if isDNSNotFound(err4) && err6 != nil {
		s := sample(service, stack, "error", "", errText(err6))
		return &s
	}
	s := sample(service, stack, "error", "", errText(err4))
	return &s
}

func metaResponseBlockedOrRegion(resp *streamResponse, re *regexp.Regexp) (region string, blocked bool) {
	if resp == nil {
		return "", false
	}
	if strings.Contains(resp.body, "executeChallenge") || strings.Contains(resp.body, "Temporarily Blocked") {
		return "", false
	}
	if resp.status == http.StatusForbidden || resp.status == http.StatusUnavailableForLegalReasons {
		return "", true
	}
	lowerURL := strings.ToLower(resp.urlHint())
	if resp.status == http.StatusOK && !strings.Contains(lowerURL, "/login") && !strings.Contains(lowerURL, "/checkpoint") {
		if m := re.FindStringSubmatch(resp.body); m != nil {
			code := strings.ToUpper(strings.TrimSpace(m[1]))
			if reISOCode.MatchString(code) {
				return code, false
			}
		}
	}
	return "", false
}

// checkMeta follows IPQuality's MediaUnlockTest_Meta logic: probe Facebook Business
// first and fall back to WhatsApp to determine the IP's Meta region/block status.
func checkMeta(client *http.Client, stack string) StreamingSample {
	headers := map[string]string{
		"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Accept-Language": "en-US,en;q=0.9",
		"Sec-Fetch-Dest":  "document",
		"Sec-Fetch-Mode":  "navigate",
		"Sec-Fetch-Site":  "none",
	}
	region := ""
	detail := ""
	sawBlocked := false

	resp1, err1 := streamDo(client, http.MethodGet, streamingURLs.metaFacebook, "", nil, headers)
	if err1 == nil {
		if r, blocked := metaResponseBlockedOrRegion(resp1, reMetaFacebookRegion); blocked {
			sawBlocked = true
		} else if r != "" {
			region = r
			detail = "facebook"
		}
	}

	var err2 error
	if region == "" && !sawBlocked {
		var resp2 *streamResponse
		resp2, err2 = streamDo(client, http.MethodGet, streamingURLs.metaWhatsApp, "", nil, headers)
		if err2 == nil {
			if r, blocked := metaResponseBlockedOrRegion(resp2, reMetaWhatsAppRegion); blocked {
				sawBlocked = true
			} else if r != "" {
				region = r
				detail = "whatsapp"
			}
		}
	}

	if sawBlocked {
		return sample("meta", stack, "blocked", "", "blocked")
	}
	if region == "CN" {
		return sample("meta", stack, "blocked", "CN", "CN")
	}
	if reISOCode.MatchString(region) {
		return sample("meta", stack, "unlocked", region, detail)
	}
	if err1 != nil && err2 != nil {
		return sample("meta", stack, "error", "", errText(err1))
	}
	return sample("meta", stack, "error", "", "no region")
}

const geminiConsentCookie = "CONSENT=YES+cb.20220301-11-p0.en+FX+700"

// Country-name -> ISO2 for the location string Gemini's K4WWud RPC
// returns (common countries; keys are lowercase).
var geminiCountryNames = map[string]string{
	"china": "CN", "hong kong": "HK", "macau": "MO", "macao": "MO", "taiwan": "TW",
	"japan": "JP", "south korea": "KR", "korea": "KR", "north korea": "KP",
	"singapore": "SG", "malaysia": "MY", "indonesia": "ID", "thailand": "TH",
	"vietnam": "VN", "philippines": "PH", "cambodia": "KH", "myanmar": "MM",
	"laos": "LA", "brunei": "BN", "india": "IN", "pakistan": "PK",
	"bangladesh": "BD", "sri lanka": "LK", "nepal": "NP", "bhutan": "BT",
	"maldives": "MV", "mongolia": "MN", "kazakhstan": "KZ", "uzbekistan": "UZ",
	"kyrgyzstan": "KG", "tajikistan": "TJ", "turkmenistan": "TM", "afghanistan": "AF",
	"united states": "US", "united states of america": "US", "usa": "US",
	"canada": "CA", "mexico": "MX", "brazil": "BR", "argentina": "AR",
	"chile": "CL", "colombia": "CO", "peru": "PE", "venezuela": "VE",
	"ecuador": "EC", "bolivia": "BO", "paraguay": "PY", "uruguay": "UY",
	"guatemala": "GT", "costa rica": "CR", "panama": "PA", "dominican republic": "DO",
	"puerto rico": "PR", "cuba": "CU", "jamaica": "JM", "bahamas": "BS",
	"the bahamas": "BS", "trinidad and tobago": "TT", "barbados": "BB",
	"el salvador": "SV", "honduras": "HN", "nicaragua": "NI", "haiti": "HT",
	"belize": "BZ", "guyana": "GY", "suriname": "SR",
	"united kingdom": "GB", "uk": "GB", "great britain": "GB", "ireland": "IE",
	"germany": "DE", "france": "FR", "spain": "ES", "portugal": "PT",
	"italy": "IT", "netherlands": "NL", "belgium": "BE", "luxembourg": "LU",
	"switzerland": "CH", "austria": "AT", "poland": "PL", "czechia": "CZ",
	"czech republic": "CZ", "slovakia": "SK", "hungary": "HU", "romania": "RO",
	"bulgaria": "BG", "greece": "GR", "croatia": "HR", "slovenia": "SI",
	"serbia": "RS", "bosnia and herzegovina": "BA", "montenegro": "ME",
	"north macedonia": "MK", "macedonia": "MK", "albania": "AL", "kosovo": "XK",
	"estonia": "EE", "latvia": "LV", "lithuania": "LT", "finland": "FI",
	"sweden": "SE", "norway": "NO", "denmark": "DK", "iceland": "IS",
	"malta": "MT", "cyprus": "CY", "monaco": "MC", "andorra": "AD",
	"liechtenstein": "LI", "san marino": "SM", "vatican city": "VA",
	"gibraltar": "GI", "isle of man": "IM", "jersey": "JE", "guernsey": "GG",
	"faroe islands": "FO", "greenland": "GL", "moldova": "MD", "ukraine": "UA",
	"belarus": "BY", "russia": "RU", "russian federation": "RU", "georgia": "GE",
	"armenia": "AM", "azerbaijan": "AZ",
	"turkey": "TR", "türkiye": "TR", "israel": "IL", "united arab emirates": "AE",
	"uae": "AE", "saudi arabia": "SA", "qatar": "QA", "kuwait": "KW",
	"bahrain": "BH", "oman": "OM", "jordan": "JO", "lebanon": "LB",
	"iraq": "IQ", "iran": "IR", "syria": "SY", "yemen": "YE", "palestine": "PS",
	"australia": "AU", "new zealand": "NZ", "fiji": "FJ", "papua new guinea": "PG",
	"guam": "GU", "french polynesia": "PF", "new caledonia": "NC", "samoa": "WS",
	"tonga": "TO", "vanuatu": "VU", "solomon islands": "SB",
	"northern mariana islands": "MP",
	"south africa":             "ZA", "egypt": "EG", "nigeria": "NG", "kenya": "KE",
	"morocco": "MA", "algeria": "DZ", "tunisia": "TN", "libya": "LY",
	"sudan": "SD", "south sudan": "SS", "ethiopia": "ET", "tanzania": "TZ",
	"uganda": "UG", "ghana": "GH", "senegal": "SN", "cameroon": "CM",
	"angola": "AO", "mozambique": "MZ", "zambia": "ZM", "zimbabwe": "ZW",
	"botswana": "BW", "namibia": "NA", "mauritius": "MU", "madagascar": "MG",
	"rwanda": "RW", "democratic republic of the congo": "CD", "dr congo": "CD",
	"republic of the congo": "CG", "congo": "CG", "somalia": "SO", "mali": "ML",
	"ivory coast": "CI", "cote d'ivoire": "CI", "côte d'ivoire": "CI",
	"reunion": "RE", "réunion": "RE", "seychelles": "SC", "antarctica": "AQ",
}

// ISO3 -> ISO2 for the code embedded in the Gemini /app page.
var geminiISO3ToISO2 = map[string]string{
	"CHN": "CN", "HKG": "HK", "MAC": "MO", "TWN": "TW", "JPN": "JP",
	"KOR": "KR", "PRK": "KP", "SGP": "SG", "MYS": "MY", "IDN": "ID",
	"THA": "TH", "VNM": "VN", "PHL": "PH", "KHM": "KH", "MMR": "MM",
	"LAO": "LA", "BRN": "BN", "IND": "IN", "PAK": "PK", "BGD": "BD",
	"LKA": "LK", "NPL": "NP", "BTN": "BT", "MDV": "MV", "MNG": "MN",
	"KAZ": "KZ", "UZB": "UZ", "KGZ": "KG", "TJK": "TJ", "TKM": "TM",
	"AFG": "AF",
	"USA": "US", "CAN": "CA", "MEX": "MX", "BRA": "BR", "ARG": "AR",
	"CHL": "CL", "COL": "CO", "PER": "PE", "VEN": "VE", "ECU": "EC",
	"BOL": "BO", "PRY": "PY", "URY": "UY", "GTM": "GT", "CRI": "CR",
	"PAN": "PA", "DOM": "DO", "PRI": "PR", "CUB": "CU", "JAM": "JM",
	"BHS": "BS", "TTO": "TT", "BRB": "BB", "SLV": "SV", "HND": "HN",
	"NIC": "NI", "HTI": "HT", "BLZ": "BZ", "GUY": "GY", "SUR": "SR",
	"GBR": "GB", "IRL": "IE", "DEU": "DE", "FRA": "FR", "ESP": "ES",
	"PRT": "PT", "ITA": "IT", "NLD": "NL", "BEL": "BE", "LUX": "LU",
	"CHE": "CH", "AUT": "AT", "POL": "PL", "CZE": "CZ", "SVK": "SK",
	"HUN": "HU", "ROU": "RO", "BGR": "BG", "GRC": "GR", "HRV": "HR",
	"SVN": "SI", "SRB": "RS", "BIH": "BA", "MNE": "ME", "MKD": "MK",
	"ALB": "AL", "XKX": "XK", "EST": "EE", "LVA": "LV", "LTU": "LT",
	"FIN": "FI", "SWE": "SE", "NOR": "NO", "DNK": "DK", "ISL": "IS",
	"MLT": "MT", "CYP": "CY", "MCO": "MC", "AND": "AD", "LIE": "LI",
	"SMR": "SM", "VAT": "VA", "GIB": "GI", "IMN": "IM", "JEY": "JE",
	"GGY": "GG", "FRO": "FO", "GRL": "GL", "MDA": "MD", "UKR": "UA",
	"BLR": "BY", "RUS": "RU", "GEO": "GE", "ARM": "AM", "AZE": "AZ",
	"TUR": "TR", "ISR": "IL", "ARE": "AE", "SAU": "SA", "QAT": "QA",
	"KWT": "KW", "BHR": "BH", "OMN": "OM", "JOR": "JO", "LBN": "LB",
	"IRQ": "IQ", "IRN": "IR", "SYR": "SY", "YEM": "YE", "PSE": "PS",
	"AUS": "AU", "NZL": "NZ", "FJI": "FJ", "PNG": "PG", "GUM": "GU",
	"PYF": "PF", "NCL": "NC", "WSM": "WS", "TON": "TO", "VUT": "VU",
	"SLB": "SB", "MNP": "MP",
	"ZAF": "ZA", "EGY": "EG", "NGA": "NG", "KEN": "KE", "MAR": "MA",
	"DZA": "DZ", "TUN": "TN", "LBY": "LY", "SDN": "SD", "SSD": "SS",
	"ETH": "ET", "TZA": "TZ", "UGA": "UG", "GHA": "GH", "SEN": "SN",
	"CMR": "CM", "AGO": "AO", "MOZ": "MZ", "ZMB": "ZM", "ZWE": "ZW",
	"BWA": "BW", "NAM": "NA", "MUS": "MU", "MDG": "MG", "RWA": "RW",
	"COD": "CD", "COG": "CG", "SOM": "SO", "MLI": "ML", "CIV": "CI",
	"REU": "RE", "SYC": "SC", "ATA": "AQ",
}

func geminiCountryNameToISO2(loc string) string {
	cand := strings.TrimSpace(loc)
	if cand == "" {
		return ""
	}
	if i := strings.LastIndex(cand, ", "); i >= 0 {
		cand = strings.TrimSpace(cand[i+2:])
	}
	lookup := func(name string) string {
		name = strings.TrimSpace(name)
		if code := geminiCountryNames[strings.ToLower(name)]; code != "" {
			return code
		}
		if i := strings.LastIndex(name, " - "); i >= 0 {
			return geminiCountryNames[strings.ToLower(strings.TrimSpace(name[i+3:]))]
		}
		return ""
	}
	if code := lookup(cand); code != "" {
		return code
	}
	if stripped := strings.Trim(cand, "0123456789- "); stripped != cand {
		if code := lookup(stripped); code != "" {
			return code
		}
	}
	if upper := strings.ToUpper(cand); reISOCode.MatchString(upper) {
		return upper
	}
	return ""
}

// geminiLocFromBatch extracts the location string from a batchexecute
// K4WWud response: the wrb.fr entry's payload is itself JSON whose
// [0][0] is the country name. Falls back to the raw SWML_DESCRIPTION
// marker when the line does not parse as JSON.
func geminiLocFromBatch(body string) string {
	for _, line := range strings.Split(body, "\n") {
		if !strings.Contains(line, `"K4WWud"`) {
			continue
		}
		var top []any
		if json.Unmarshal([]byte(strings.TrimSpace(line)), &top) != nil {
			continue
		}
		entries := top
		if len(top) >= 3 {
			if tag, ok := top[0].(string); ok && tag == "wrb.fr" {
				entries = []any{top}
			}
		}
		for _, entry := range entries {
			fields, ok := entry.([]any)
			if !ok || len(fields) < 3 {
				continue
			}
			tag, _ := fields[0].(string)
			rpc, _ := fields[1].(string)
			if tag != "wrb.fr" || rpc != "K4WWud" {
				continue
			}
			innerJSON, ok := fields[2].(string)
			if !ok {
				continue
			}
			var inner []any
			if json.Unmarshal([]byte(innerJSON), &inner) != nil || len(inner) == 0 {
				continue
			}
			first, ok := inner[0].([]any)
			if !ok || len(first) == 0 {
				continue
			}
			if loc, ok := first[0].(string); ok && strings.TrimSpace(loc) != "" {
				return strings.TrimSpace(loc)
			}
		}
	}
	if m := reGeminiSWML.FindStringSubmatch(body); m != nil {
		return strings.TrimSpace(m[1])
	}
	if m := reGeminiSWMLPlain.FindStringSubmatch(body); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// checkGemini follows Stance-git/ip-quality's probe_ai_gemini: a
// batchexecute K4WWud RPC yields the location country name, and the
// /app page embeds an ISO3 code as fallback. Both requests carry the
// CONSENT cookie and run in parallel.
func checkGemini(client *http.Client, stack string) StreamingSample {
	headers := map[string]string{
		"Cookie":          geminiConsentCookie,
		"Accept-Language": "en-US,en;q=0.9",
	}
	form := url.Values{"f.req": {`[[["K4WWud","[[0],[\"en-US\"]]",null,"generic"]]]`}}
	var batchResp, appResp *streamResponse
	var batchErr, appErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		batchResp, batchErr = streamDo(client, http.MethodPost, streamingURLs.geminiBatch,
			"application/x-www-form-urlencoded;charset=UTF-8", []byte(form.Encode()), headers)
	}()
	go func() {
		defer wg.Done()
		appResp, appErr = streamDo(client, http.MethodGet, streamingURLs.geminiApp, "", nil, headers)
	}()
	wg.Wait()

	loc := ""
	batchBody, batchURL := "", ""
	batchStatus := 0
	if batchResp != nil {
		batchBody = batchResp.body
		batchStatus = batchResp.status
		batchURL = strings.ToLower(batchResp.urlHint())
		loc = geminiLocFromBatch(batchBody)
	}
	region := geminiCountryNameToISO2(loc)
	appURL, appStatus := "", 0
	if appResp != nil {
		appURL = strings.ToLower(appResp.urlHint())
		appStatus = appResp.status
		if region == "" {
			if m := reGeminiISO3.FindStringSubmatch(appResp.body); m != nil {
				region = geminiISO3ToISO2[m[1]]
			}
		}
	}
	detail := loc
	if detail == "" {
		detail = region
	}

	if region == "CN" || strings.Contains(appURL, "google.cn") || strings.Contains(batchURL, "google.cn") {
		return sample("gemini", stack, "blocked", "CN", "CN")
	}
	sorry := strings.Contains(appURL, "/sorry") || strings.Contains(batchBody, "google.com/sorry")
	if sorry || appStatus == http.StatusTooManyRequests || batchStatus == http.StatusTooManyRequests {
		d := "sorry"
		if appStatus == http.StatusTooManyRequests || batchStatus == http.StatusTooManyRequests {
			d = "rate limited (429)"
		}
		return sample("gemini", stack, "error", region, d)
	}
	if strings.Contains(appURL, "/faq") || strings.Contains(appURL, "unavailable") ||
		strings.Contains(appURL, "support.google.com") ||
		appStatus == http.StatusForbidden || appStatus == http.StatusUnavailableForLegalReasons {
		if detail == "" {
			detail = "unavailable"
		}
		return sample("gemini", stack, "blocked", region, detail)
	}
	switch region {
	case "RU", "BY", "IR", "KP", "SY", "CU": // HK/MO supported; CN handled above
		return sample("gemini", stack, "blocked", region, detail)
	}
	if loc != "" || appStatus == http.StatusOK {
		if detail == "" {
			detail = "app"
		}
		return sample("gemini", stack, "unlocked", region, detail)
	}
	if batchErr != nil && appErr != nil {
		return sample("gemini", stack, "error", "", errText(batchErr))
	}
	if batchErr != nil {
		return sample("gemini", stack, "error", region, errText(batchErr))
	}
	if appErr != nil {
		return sample("gemini", stack, "error", region, errText(appErr))
	}
	return sample("gemini", stack, "error", region,
		fmt.Sprintf("no region batch:%d app:%d", batchStatus, appStatus))
}

// checkStreamingService runs one service check on one stack.
func checkStreamingService(service, stack string) StreamingSample {
	if stack == "ipv6" {
		if pre := streamingIPv6Precheck(service, stack); pre != nil {
			return *pre
		}
	}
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
	case "meta":
		return checkMeta(client, stack)
	case "gemini":
		return checkGemini(client, stack)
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
// unavailable rather than blocked. On the IPv6 stack, a service whose primary
// endpoint has no AAAA record yields an unsupported sample instead.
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
