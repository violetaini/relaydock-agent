package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/violetaini/relaydock-agent/internal/config"
	"github.com/violetaini/relaydock-agent/internal/constants"
)

func TestProbeStartupSuppressesInitialHTTPFallback(t *testing.T) {
	if constants.WebSocketHandshakeTimeout < 25*time.Second {
		t.Fatalf("WebSocketHandshakeTimeout=%v want >= 25s", constants.WebSocketHandshakeTimeout)
	}
	if constants.WebSocketReadDeadline < 30*time.Second {
		t.Fatalf("WebSocketReadDeadline=%v want >= 30s", constants.WebSocketReadDeadline)
	}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cfg := &config.Config{
		MasterURL:             srv.URL,
		Token:                 "probe-token",
		ConnectionMode:        "websocket",
		XrayMode:              config.XrayModeProbe,
		TrafficReportInterval: 10 * time.Millisecond,
		SpeedReportInterval:   10 * time.Millisecond,
	}
	client := NewClient(cfg)
	if !client.suppressInitialProbeHTTPFallback() {
		t.Fatal("expected initial probe in websocket mode to suppress HTTP fallback before WS auth")
	}

	client.waitWithTrafficReport(context.Background(), 35*time.Millisecond)
	if got := hits.Load(); got != 0 {
		t.Fatalf("expected zero HTTP fallback requests during initial probe backoff, got %d", got)
	}

	client.wsAuthenticatedOnce.Store(true)
	if client.suppressInitialProbeHTTPFallback() {
		t.Fatal("expected suppression to clear once WS authenticated")
	}
}
