package agent

import (
	"bytes"
	"strings"
	"testing"

	"github.com/gorilla/websocket"
)

func TestWebSSHDialsOnlyTheConfiguredHTTPSMaster(t *testing.T) {
	endpoint, ok := webSSHURL("https://panel.example.test:9443/other")
	if !ok || endpoint != "wss://panel.example.test:9443/api/plugins/webssh/agent" {
		t.Fatalf("unexpected endpoint: %q", endpoint)
	}
	for _, address := range []string{"http://panel.example.test", "https://user@panel.example.test/", "https://panel.example.test/?auth=test", "https:///missing-host"} {
		if _, ok := webSSHURL(address); ok {
			t.Fatalf("accepted unsafe master address: %q", address)
		}
	}
	invitation := webSSHInvitation{SessionID: strings.Repeat("a", 24), Ticket: strings.Repeat("b", 64)}
	if !invitation.valid() {
		t.Fatal("valid invitation was rejected")
	}
	invitation.SessionID = "other.service"
	if invitation.valid() {
		t.Fatal("unsafe unit identifier was accepted")
	}
}

type mockWebSSHTerminal struct {
	bytes.Buffer
	cols, rows uint16
}

func (m *mockWebSSHTerminal) Close() error { return nil }
func (m *mockWebSSHTerminal) Resize(cols, rows uint16) error {
	m.cols, m.rows = cols, rows
	return nil
}

func TestWebSSHAgentAcceptsOnlyBoundedTerminalInput(t *testing.T) {
	terminal := &mockWebSSHTerminal{}
	if !applyWebSSHInput(terminal, websocket.TextMessage, []byte(`{"rows":24,"cols":80}`)) || terminal.cols != 80 || terminal.rows != 24 {
		t.Fatal("resize did not reach the local terminal")
	}
	if !applyWebSSHInput(terminal, websocket.BinaryMessage, []byte("fixture")) || terminal.String() != "fixture" {
		t.Fatal("binary input did not reach the local terminal")
	}
	if applyWebSSHInput(terminal, websocket.TextMessage, []byte(`{"rows":2000,"cols":80}`)) ||
		applyWebSSHInput(terminal, websocket.TextMessage, []byte(`{"cmd":"fixture"}`)) ||
		applyWebSSHInput(terminal, websocket.BinaryMessage, make([]byte, webSSHMaxFrame+1)) {
		t.Fatal("invalid terminal frame was accepted")
	}

	longPaste := strings.Repeat("curl -fsSL https://example.test/openwrt.sh | sh;", 4)
	terminal.Reset()
	if !applyWebSSHInput(terminal, websocket.BinaryMessage, []byte(longPaste)) || terminal.String() != longPaste {
		t.Fatalf("paced paste corrupted payload: got %q, want %q", terminal.String(), longPaste)
	}
}
