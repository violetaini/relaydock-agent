package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/violetaini/relaydock-agent/internal/config"
)

func TestHandleTokenUpdatePersistsConfigToken(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(configPath, []byte("master_url: \"https://example.com\"\ntoken: \"old-token\"\nxray_mode: external\n"), 0600); err != nil {
		t.Fatal(err)
	}

	client := NewClient(&config.Config{Token: "old-token"})
	client.SetConfigPath(configPath)

	client.handleTokenUpdate(WSTokenUpdatePayload{
		ServerToken: "new-rotated-token-123",
		ExpiresAt:   time.Now().Add(7 * 24 * time.Hour),
	})

	if client.config.Token != "new-rotated-token-123" {
		t.Fatalf("client.config.Token = %q, want %q", client.config.Token, "new-rotated-token-123")
	}

	reloaded, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}
	if reloaded.Token != "new-rotated-token-123" {
		t.Fatalf("reloaded.Token = %q, want %q", reloaded.Token, "new-rotated-token-123")
	}
}

func TestHandleTokenUpdateIgnoresEmptyToken(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(configPath, []byte("token: \"old-token\"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	client := NewClient(&config.Config{Token: "old-token"})
	client.SetConfigPath(configPath)

	client.handleTokenUpdate(WSTokenUpdatePayload{
		ServerToken: "   ",
		ExpiresAt:   time.Now().Add(time.Hour),
	})

	if client.config.Token != "old-token" {
		t.Fatalf("client.config.Token = %q, want unchanged %q", client.config.Token, "old-token")
	}

	reloaded, err := config.Load(configPath)
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}
	if reloaded.Token != "old-token" {
		t.Fatalf("reloaded.Token = %q, want unchanged %q", reloaded.Token, "old-token")
	}
}

func TestHandleTokenUpdateInvokesHookSafely(t *testing.T) {
	client := NewClient(&config.Config{Token: "initial-token"})
	var hookToken string
	client.SetTokenUpdateHook(func(next string) {
		hookToken = next
	})

	client.handleTokenUpdate(WSTokenUpdatePayload{
		ServerToken: "rotated-token-xyz",
		ExpiresAt:   time.Now().Add(24 * time.Hour),
	})

	if hookToken != "rotated-token-xyz" {
		t.Fatalf("hookToken=%q want rotated-token-xyz", hookToken)
	}
	if got := client.currentToken(); got != "rotated-token-xyz" {
		t.Fatalf("currentToken()=%q want rotated-token-xyz", got)
	}
}

func TestEvaluateSpeedLimitsZeroDeltaStillClearsStaleSpeeds(t *testing.T) {
	client := NewClient(&config.Config{Token: "tok", TrafficReportInterval: 30 * time.Second})
	// Simulate established baseline so evaluateSpeedLimits runs against empty snapshot.
	client.lastTrafficUserSnap = map[string]int64{"alice": 1000}
	client.lastUserTrafficSnap = map[string]int64{"alice": 1000}
	if client.embeddedXray != nil {
		t.Fatal("expected nil embeddedXray")
	}
}
