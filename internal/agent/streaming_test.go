package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// fakeStreamingDNS installs a deterministic streamingLookupIP. answers maps
// network ("ip4"/"ip6") to the IPs/errors to return; calls records lookups.
func fakeStreamingDNS(t *testing.T, answers map[string]struct {
	ips []net.IP
	err error
}) *[]string {
	t.Helper()
	orig := streamingLookupIP
	calls := &[]string{}
	streamingLookupIP = func(_ context.Context, network, _ string) ([]net.IP, error) {
		*calls = append(*calls, network)
		ans, ok := answers[network]
		if !ok {
			return nil, errors.New("unexpected lookup network " + network)
		}
		return ans.ips, ans.err
	}
	t.Cleanup(func() { streamingLookupIP = orig })
	return calls
}

func dnsNotFound(host string) error {
	return &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

func TestStreamingIPv6Precheck(t *testing.T) {
	origPrem := streamingURLs.youtubePrem
	streamingURLs.youtubePrem = "https://www.youtube.com/premium"
	t.Cleanup(func() { streamingURLs.youtubePrem = origPrem })

	v6 := []net.IP{net.ParseIP("2607:f8b0:4000::1")}
	v4 := []net.IP{net.ParseIP("142.250.0.1")}

	tests := []struct {
		name    string
		answers map[string]struct {
			ips []net.IP
			err error
		}
		wantStatus string // "" means the probe may proceed
		wantCalls  []string
	}{
		{
			name: "AAAA present proceeds",
			answers: map[string]struct {
				ips []net.IP
				err error
			}{"ip6": {ips: v6}},
			wantStatus: "",
			wantCalls:  []string{"ip6"},
		},
		{
			name: "no AAAA but A present is unsupported",
			answers: map[string]struct {
				ips []net.IP
				err error
			}{
				"ip6": {err: dnsNotFound("www.youtube.com")},
				"ip4": {ips: v4},
			},
			wantStatus: "unsupported",
			wantCalls:  []string{"ip6", "ip4"},
		},
		{
			name: "empty AAAA answer but A present is unsupported",
			answers: map[string]struct {
				ips []net.IP
				err error
			}{
				"ip6": {ips: nil},
				"ip4": {ips: v4},
			},
			wantStatus: "unsupported",
			wantCalls:  []string{"ip6", "ip4"},
		},
		{
			name: "AAAA resolver failure stays error",
			answers: map[string]struct {
				ips []net.IP
				err error
			}{
				"ip6": {err: &net.DNSError{Err: "server misbehaving", Name: "www.youtube.com", IsTemporary: true}},
			},
			wantStatus: "error",
			wantCalls:  []string{"ip6"},
		},
		{
			name: "NXDOMAIN on both stacks stays error",
			answers: map[string]struct {
				ips []net.IP
				err error
			}{
				"ip6": {err: dnsNotFound("www.youtube.com")},
				"ip4": {err: dnsNotFound("www.youtube.com")},
			},
			wantStatus: "error",
			wantCalls:  []string{"ip6", "ip4"},
		},
		{
			name: "A lookup failure stays error",
			answers: map[string]struct {
				ips []net.IP
				err error
			}{
				"ip6": {err: dnsNotFound("www.youtube.com")},
				"ip4": {err: errors.New("dns boom")},
			},
			wantStatus: "error",
			wantCalls:  []string{"ip6", "ip4"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := fakeStreamingDNS(t, tc.answers)
			got := streamingIPv6Precheck("youtube", "ipv6")
			if tc.wantStatus == "" {
				if got != nil {
					t.Fatalf("precheck = %+v, want nil (proceed)", *got)
				}
			} else {
				if got == nil {
					t.Fatalf("precheck = nil, want status %q", tc.wantStatus)
				}
				if got.Status != tc.wantStatus {
					t.Fatalf("status = %q, want %q (detail %q)", got.Status, tc.wantStatus, got.Detail)
				}
				if got.Service != "youtube" || got.Stack != "ipv6" {
					t.Fatalf("sample = %+v, want youtube/ipv6", *got)
				}
				if tc.wantStatus == "unsupported" &&
					(!strings.Contains(got.Detail, "www.youtube.com") || !strings.Contains(got.Detail, "no IPv6")) {
					t.Fatalf("unsupported detail %q should name the host and the missing IPv6 record", got.Detail)
				}
			}
			if strings.Join(*calls, ",") != strings.Join(tc.wantCalls, ",") {
				t.Fatalf("lookup calls = %v, want %v", *calls, tc.wantCalls)
			}
		})
	}
}

// youtubeTestServer serves a minimal Premium page (plus the CDN mapping the
// checker also fetches) and counts hits.
func youtubeTestServer(t *testing.T, listener net.Listener) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	hits := &atomic.Int32{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if strings.Contains(r.URL.Path, "report_mapping") {
			_, _ = w.Write([]byte("203.0.113.1 => hkg01"))
			return
		}
		_, _ = w.Write([]byte(`{"GL":"HK"}`))
	}))
	if listener != nil {
		srv.Listener = listener
	}
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, hits
}

func pointYouTubeAt(t *testing.T, base string) {
	t.Helper()
	origPrem, origCDN := streamingURLs.youtubePrem, streamingURLs.youtubeCDN
	streamingURLs.youtubePrem = base + "/premium"
	streamingURLs.youtubeCDN = base + "/report_mapping"
	t.Cleanup(func() {
		streamingURLs.youtubePrem, streamingURLs.youtubeCDN = origPrem, origCDN
	})
}

func TestCheckStreamingServiceIPv6UnsupportedSendsNoRequest(t *testing.T) {
	srv, hits := youtubeTestServer(t, nil)
	// Hostname (not an IP literal) so the DNS precheck is what gates the probe.
	pointYouTubeAt(t, strings.Replace(srv.URL, "127.0.0.1", "localhost", 1))
	fakeStreamingDNS(t, map[string]struct {
		ips []net.IP
		err error
	}{
		"ip6": {err: dnsNotFound("localhost")},
		"ip4": {ips: []net.IP{net.ParseIP("127.0.0.1")}},
	})

	got := checkStreamingService("youtube", "ipv6")
	if got.Status != "unsupported" {
		t.Fatalf("status = %q, want unsupported (detail %q)", got.Status, got.Detail)
	}
	if hits.Load() != 0 {
		t.Fatalf("server hits = %d, want 0 (no request for unsupported)", hits.Load())
	}
}

func TestCheckStreamingServiceIPv4UnaffectedByPrecheck(t *testing.T) {
	srv, hits := youtubeTestServer(t, nil)
	pointYouTubeAt(t, strings.Replace(srv.URL, "127.0.0.1", "localhost", 1))
	// Even a DNS answer that would mark the service IPv4-only must not be
	// consulted, let alone gate, the IPv4 stack.
	calls := fakeStreamingDNS(t, map[string]struct {
		ips []net.IP
		err error
	}{
		"ip6": {err: dnsNotFound("localhost")},
		"ip4": {ips: []net.IP{net.ParseIP("127.0.0.1")}},
	})

	got := checkStreamingService("youtube", "ipv4")
	if got.Status != "unlocked" || got.Region != "HK" {
		t.Fatalf("sample = %+v, want unlocked HK", got)
	}
	if len(*calls) != 0 {
		t.Fatalf("lookup calls = %v, want none on the ipv4 stack", *calls)
	}
	if hits.Load() == 0 {
		t.Fatal("server hits = 0, want the probe request to go out")
	}
}

func TestCheckStreamingServiceIPv6WithAAAAProbesNormally(t *testing.T) {
	if ips, err := net.DefaultResolver.LookupIP(context.Background(), "ip6", "localhost"); err != nil || len(ips) == 0 {
		t.Skipf("localhost has no IPv6 resolution here: %v", err)
	}
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("cannot listen on ::1: %v", err)
	}
	srv, hits := youtubeTestServer(t, listener)
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = srv
	pointYouTubeAt(t, "http://localhost:"+port)
	fakeStreamingDNS(t, map[string]struct {
		ips []net.IP
		err error
	}{
		"ip6": {ips: []net.IP{net.ParseIP("::1")}},
	})

	got := checkStreamingService("youtube", "ipv6")
	if got.Status != "unlocked" || got.Region != "HK" {
		t.Fatalf("sample = %+v, want unlocked HK", got)
	}
	if hits.Load() == 0 {
		t.Fatal("server hits = 0, want the probe request to go out")
	}
}

// geminiBatchBody builds a batchexecute K4WWud response whose inner
// payload is [["<loc>","SWML_DESCRIPTION"]], like the real RPC.
func geminiBatchBody(loc string) string {
	inner, _ := json.Marshal([]any{[]any{loc, "SWML_DESCRIPTION"}})
	outer, _ := json.Marshal([]any{[]any{"wrb.fr", "K4WWud", string(inner), nil, nil, nil, "generic"}})
	return ")]}'\n\n" + string(outer)
}

type geminiCapture struct {
	mu        sync.Mutex
	batchForm string
	batchCk   string
	appCk     string
	hits      int
}

// geminiTestServer serves the batchexecute and /app endpoints with the
// given bodies/statuses (status 0 means 200) and points streamingURLs
// at it. appRedirect, when set, redirects /app there instead.
func geminiTestServer(t *testing.T, batchBody string, batchStatus int, appBody string, appStatus int, appRedirect string) (*httptest.Server, *geminiCapture) {
	t.Helper()
	cap := &geminiCapture{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cap.mu.Lock()
		cap.hits++
		cap.mu.Unlock()
		switch {
		case strings.Contains(r.URL.Path, "batchexecute"):
			if r.Method != http.MethodPost {
				t.Errorf("batchexecute method = %q, want POST", r.Method)
			}
			_ = r.ParseForm()
			cap.mu.Lock()
			cap.batchForm = r.Form.Get("f.req")
			cap.batchCk = r.Header.Get("Cookie")
			cap.mu.Unlock()
			if batchStatus != 0 {
				w.WriteHeader(batchStatus)
			}
			_, _ = w.Write([]byte(batchBody))
		case r.URL.Path == "/app":
			cap.mu.Lock()
			cap.appCk = r.Header.Get("Cookie")
			cap.mu.Unlock()
			if appRedirect != "" {
				http.Redirect(w, r, appRedirect, http.StatusFound)
				return
			}
			if appStatus != 0 {
				w.WriteHeader(appStatus)
			}
			_, _ = w.Write([]byte(appBody))
		default:
			_, _ = w.Write([]byte(appBody))
		}
	}))
	t.Cleanup(srv.Close)
	origBatch, origApp := streamingURLs.geminiBatch, streamingURLs.geminiApp
	streamingURLs.geminiBatch = srv.URL + "/_/BardChatUi/data/batchexecute?rpcids=K4WWud&hl=en"
	streamingURLs.geminiApp = srv.URL + "/app?hl=en"
	t.Cleanup(func() {
		streamingURLs.geminiBatch, streamingURLs.geminiApp = origBatch, origApp
	})
	return srv, cap
}

func TestCheckGemini(t *testing.T) {
	tests := []struct {
		name        string
		batchBody   string
		batchStatus int
		appBody     string
		appStatus   int
		appRedirect string
		wantStatus  string
		wantRegion  string
		wantDetail  string
	}{
		{
			name:       "unlocked JP from K4WWud location",
			batchBody:  geminiBatchBody("Japan"),
			appBody:    `<html>gemini</html>`,
			wantStatus: "unlocked",
			wantRegion: "JP",
			wantDetail: "Japan",
		},
		{
			name:       "SWML regex fallback when JSON is malformed",
			batchBody:  `garbage "K4WWud" [[\"Singapore\",\"SWML_DESCRIPTION\"]] trailing`,
			appBody:    `<html>gemini</html>`,
			wantStatus: "unlocked",
			wantRegion: "SG",
			wantDetail: "Singapore",
		},
		{
			name:       "CN blocked",
			batchBody:  geminiBatchBody("China"),
			appBody:    `<html>gemini</html>`,
			wantStatus: "blocked",
			wantRegion: "CN",
			wantDetail: "CN",
		},
		{
			name:       "HK unlocked",
			batchBody:  geminiBatchBody("Hong Kong"),
			appBody:    `<html>gemini</html>`,
			wantStatus: "unlocked",
			wantRegion: "HK",
			wantDetail: "Hong Kong",
		},
		{
			name:       "RU blocked via ISO3",
			batchBody:  ``,
			appBody:    `<script>[1,2,1,200,"RUS"]</script>`,
			wantStatus: "blocked",
			wantRegion: "RU",
			wantDetail: "RU",
		},
		{
			name:       "429 rate limited is error",
			batchBody:  ``,
			appStatus:  http.StatusTooManyRequests,
			wantStatus: "error",
			wantRegion: "",
			wantDetail: "rate limited (429)",
		},
		{
			name:        "sorry redirect is error",
			batchBody:   ``,
			appRedirect: "/sorry/index",
			appBody:     `<html>sorry</html>`,
			wantStatus:  "error",
			wantRegion:  "",
			wantDetail:  "sorry",
		},
		{
			name:        "faq redirect is blocked",
			batchBody:   geminiBatchBody("Japan"),
			appRedirect: "/faq",
			appBody:     `<html>faq</html>`,
			wantStatus:  "blocked",
			wantRegion:  "JP",
			wantDetail:  "Japan",
		},
		{
			name:       "app 403 is blocked",
			batchBody:  geminiBatchBody("Japan"),
			appStatus:  http.StatusForbidden,
			wantStatus: "blocked",
			wantRegion: "JP",
			wantDetail: "Japan",
		},
		{
			name:       "ISO3 fallback from app page",
			batchBody:  `)]}'` + "\n\n" + `[["wrb.fr","K4WWud",null,null,null,null,"generic"]]`,
			appBody:    `<script>["x",2,1,200,"SGP","y"]</script>`,
			wantStatus: "unlocked",
			wantRegion: "SG",
			wantDetail: "SG",
		},
		{
			name:       "app 200 without region unlocked",
			batchBody:  ``,
			appBody:    `<html>gemini</html>`,
			wantStatus: "unlocked",
			wantRegion: "",
			wantDetail: "app",
		},
		{
			name:        "no data is error",
			batchBody:   ``,
			batchStatus: http.StatusInternalServerError,
			appStatus:   http.StatusInternalServerError,
			wantStatus:  "error",
			wantRegion:  "",
			wantDetail:  "no region batch:500 app:500",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, cap := geminiTestServer(t, tc.batchBody, tc.batchStatus, tc.appBody, tc.appStatus, tc.appRedirect)
			got := checkGemini(srv.Client(), "ipv4")
			if got.Service != "gemini" || got.Status != tc.wantStatus || got.Region != tc.wantRegion || got.Detail != tc.wantDetail {
				t.Fatalf("sample = %+v, want service=gemini status=%q region=%q detail=%q",
					got, tc.wantStatus, tc.wantRegion, tc.wantDetail)
			}
			cap.mu.Lock()
			defer cap.mu.Unlock()
			if cap.batchForm != `[[["K4WWud","[[0],[\"en-US\"]]",null,"generic"]]]` {
				t.Fatalf("f.req = %q, want K4WWud generic form", cap.batchForm)
			}
			if !strings.Contains(cap.batchCk, "CONSENT=") || !strings.Contains(cap.appCk, "CONSENT=") {
				t.Fatalf("cookies batch=%q app=%q, want CONSENT on both", cap.batchCk, cap.appCk)
			}
		})
	}
}
