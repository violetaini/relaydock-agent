package agent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"runtime"
	"time"

	"github.com/gorilla/websocket"
	"github.com/violetaini/relaydock-agent/internal/util"
	"gopkg.in/yaml.v3"
)

const webSSHMaxFrame = 8192

type webSSHInvitation struct {
	SessionID string `json:"session_id"`
	Ticket    string `json:"ticket"`
}

func (i webSSHInvitation) valid() bool {
	_, idErr := hex.DecodeString(i.SessionID)
	_, ticketErr := hex.DecodeString(i.Ticket)
	return len(i.SessionID) == 24 && len(i.Ticket) == 64 && idErr == nil && ticketErr == nil
}

type webSSHTerminal interface {
	io.ReadWriteCloser
	Resize(cols, rows uint16) error
}

func webSSHURL(master string) (string, bool) {
	u, err := url.Parse(master)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", false
	}
	return (&url.URL{Scheme: "wss", Host: u.Host, Path: "/api/plugins/webssh/agent"}).String(), true
}

// WebSSHLocalPolicyEnabled reports whether the local policy permits WebSSH.
func WebSSHLocalPolicyEnabled(configPath string) bool {
	return webSSHOperatorEnabled(configPath)
}

func decodeWebSSHPolicy(r io.Reader) bool {
	var policy struct {
		Enabled *bool `yaml:"webssh_enabled"`
	}
	d := yaml.NewDecoder(r)
	d.KnownFields(true)
	return d.Decode(&policy) == nil && d.Decode(new(any)) == io.EOF && policy.Enabled != nil && *policy.Enabled
}

func (c *Client) webSSHAvailable() bool {
	return c.webSSHState() == "ready"
}

func (c *Client) webSSHState() string {
	state, _ := c.webSSHDiagnostic()
	return state
}

func (c *Client) webSSHDiagnostic() (string, string) {
	if _, safe := webSSHURL(c.config.MasterURL); !safe {
		return "unsupported", "master_url_not_https"
	}
	if c.masterPubKey == nil {
		return "unsupported", "master_public_key_missing"
	}
	if ok, reason := webSSHWorkerDiagnostic(c.configPath); !ok {
		return "unsupported", reason
	}
	if !webSSHOperatorEnabledCached(c.configPath) {
		if runtime.GOOS == "windows" {
			return "disabled", "windows_local_policy_required"
		}
		if util.IsPortableAgent() {
			return "disabled", "openwrt_local_policy_required"
		}
		return "disabled", "local_policy_disabled"
	}
	return "ready", ""
}

func (c *Client) openWebSSH(control context.Context, invitation webSSHInvitation) {
	if control.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(control)
	c.webSSHMu.Lock()
	if c.webSSHCancel != nil {
		c.webSSHCancel()
	}
	c.webSSHCancel = cancel
	c.webSSHMu.Unlock()

	go func() {
		defer cancel()
		// Let the previous session clean up its PTY before starting the next one.
		c.webSSHRun.Lock()
		defer c.webSSHRun.Unlock()
		if ctx.Err() == nil && c.webSSHAvailable() {
			c.runWebSSH(ctx, invitation)
		}
	}()
}

func (c *Client) runWebSSH(control context.Context, invitation webSSHInvitation) {
	remote, ok := webSSHURL(c.config.MasterURL)
	if !ok || !invitation.valid() {
		return
	}
	ctx, cancel := context.WithTimeout(control, time.Hour)
	defer cancel()
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second, NetDialContext: c.preferV4DialContext}
	conn, response, err := dialer.DialContext(ctx, remote, http.Header{"Authorization": {"Bearer " + invitation.Ticket}})
	if err != nil {
		log.Printf("[WebSSH] Agent dial failed: %v", err)
		if response != nil {
			response.Body.Close()
		}
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	conn.SetReadLimit(webSSHMaxFrame)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	kind, start, err := conn.ReadMessage()
	if err != nil || kind != websocket.TextMessage || string(start) != "start" {
		log.Printf("[WebSSH] Handshake failed before start: %v", err)
		return
	}
	terminal, err := startWebSSHWorker(ctx, invitation.SessionID, c.configPath)
	if err != nil {
		log.Printf("[WebSSH] Failed to start root terminal: %v", err)
		return
	}
	defer terminal.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, []byte("ready")); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(40 * time.Second))
	conn.SetPingHandler(func(data string) error {
		_ = conn.SetReadDeadline(time.Now().Add(40 * time.Second))
		return conn.WriteControl(websocket.PongMessage, []byte(data), time.Now().Add(time.Second))
	})

	end := make(chan struct{}, 2)
	go func() {
		defer func() { end <- struct{}{} }()
		buf := make([]byte, webSSHMaxFrame)
		for {
			n, err := terminal.Read(buf)
			if n != 0 {
				_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
				if conn.WriteMessage(websocket.BinaryMessage, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		defer func() { end <- struct{}{} }()
		for {
			kind, payload, err := conn.ReadMessage()
			if err != nil || !applyWebSSHInput(terminal, kind, payload) {
				return
			}
		}
	}()
	policy := time.NewTicker(time.Second)
	defer policy.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-end:
			return
		case <-policy.C:
			if !webSSHOperatorEnabled(c.configPath) {
				return
			}
		}
	}
}

const webSSHPasteChunkBytes = 32

func writeWebSSHPaced(terminal webSSHTerminal, payload []byte) bool {
	if len(payload) <= webSSHPasteChunkBytes {
		n, err := terminal.Write(payload)
		return err == nil && n == len(payload)
	}
	for offset := 0; offset < len(payload); offset += webSSHPasteChunkBytes {
		end := offset + webSSHPasteChunkBytes
		if end > len(payload) {
			end = len(payload)
		}
		chunk := payload[offset:end]
		n, err := terminal.Write(chunk)
		if err != nil || n != len(chunk) {
			return false
		}
		if end < len(payload) {
			time.Sleep(4 * time.Millisecond)
		}
	}
	return true
}

func applyWebSSHInput(terminal webSSHTerminal, kind int, payload []byte) bool {
	if kind == websocket.BinaryMessage && len(payload) > 0 && len(payload) <= webSSHMaxFrame {
		return writeWebSSHPaced(terminal, payload)
	}
	var size struct {
		Cols uint16 `json:"cols"`
		Rows uint16 `json:"rows"`
	}
	return kind == websocket.TextMessage && len(payload) <= 64 && json.Unmarshal(payload, &size) == nil &&
		size.Cols > 0 && size.Cols <= 512 && size.Rows > 0 && size.Rows <= 256 && terminal.Resize(size.Cols, size.Rows) == nil
}
