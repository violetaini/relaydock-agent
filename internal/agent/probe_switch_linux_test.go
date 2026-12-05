//go:build linux

package agent

import (
	"crypto/ed25519"
	"path/filepath"
	"testing"

	"github.com/violetaini/relaydock-agent/internal/config"
	"github.com/violetaini/relaydock-agent/internal/constants"
)

func TestCanonicalProbeSwitchConfigPathResolvesRelativePath(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	resolvedDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		resolvedDir = dir
	}
	want := filepath.Join(resolvedDir, "config.yaml")
	if got := canonicalProbeSwitchConfigPath("./config.yaml"); got != want {
		t.Fatalf("canonicalProbeSwitchConfigPath(./config.yaml) = %q, want %q", got, want)
	}
}

func TestProbeSwitchDiagnosticReportsReasonCodes(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	c := NewClient(&config.Config{
		MasterURL:      "https://panel.example",
		ConnectionMode: string(ModeWebSocket),
		XrayMode:       "embedded",
	})
	c.masterPubKey = nil
	if ok, reason := c.probeSwitchDiagnostic(); ok || (reason != "master_public_key_missing" && reason != "not_root") {
		t.Fatalf("unexpected diagnostic without key: ok=%v reason=%q", ok, reason)
	}

	c.masterPubKey = pub
	c.config.MasterURL = "http://panel.example"
	if ok, reason := c.probeSwitchDiagnostic(); ok || (reason != "master_url_not_https" && reason != "not_root") {
		t.Fatalf("unexpected diagnostic with non-https URL: ok=%v reason=%q", ok, reason)
	}

	c.config.MasterURL = "https://panel.example"
	c.config.ConnectionMode = constants.ConnectionModeAuto
	c.setCurrentMode(ModeHTTP)
	if ok, reason := c.probeSwitchDiagnostic(); ok || (reason != "connection_mode_not_websocket" && reason != "not_root") {
		t.Fatalf("unexpected diagnostic without active WebSocket: ok=%v reason=%q", ok, reason)
	}
}
