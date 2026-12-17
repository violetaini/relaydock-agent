package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/violetaini/relaydock-agent/internal/constants"
)

const (
	defaultExpiryGuardEnvFile    = "/etc/arcway-expiry-guard.env"
	expiryGuardProxyPortOffset   = 1
	maxExpiryGuardProxyBodyBytes = 256 << 10
	maxExpiryGuardReplyBytes     = 64 << 10
)

const (
	guardWireHeaderTimestamp = "X-Arcway-Guard-Timestamp"
	guardWireHeaderNonce     = "X-Arcway-Guard-Nonce"
	guardWireHeaderSignature = "X-Arcway-Guard-Signature"
)

type expiryGuardProxyRequest struct {
	Method    string `json:"method"`
	Path      string `json:"path"`
	Timestamp string `json:"timestamp"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
	BodyB64   string `json:"body_b64"`
}

type expiryGuardProxyResponse struct {
	Status  int    `json:"status"`
	BodyB64 string `json:"body_b64"`
}

var expiryGuardLoopbackClient = &http.Client{
	Timeout: 4 * time.Second,
	Transport: &http.Transport{
		Proxy: nil,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func parseExpiryGuardListenPort(raw string) (int, bool) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, `"'`)
	if trimmed == "" {
		return 0, false
	}
	_, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		if strings.HasPrefix(trimmed, ":") {
			portStr = strings.TrimPrefix(trimmed, ":")
		} else {
			return 0, false
		}
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port <= 0 || port > 65535 {
		return 0, false
	}
	return port, true
}

func resolveLocalExpiryGuardPortFrom(listenPort int, envListen, envFilePath string) (int, error) {
	if port, ok := parseExpiryGuardListenPort(envListen); ok {
		return port, nil
	}
	if strings.TrimSpace(envFilePath) != "" {
		if data, err := os.ReadFile(envFilePath); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if value, ok := strings.CutPrefix(line, "ARCWAY_GUARD_LISTEN="); ok {
					if port, valid := parseExpiryGuardListenPort(value); valid {
						return port, nil
					}
				}
			}
		}
	}
	if listenPort <= 0 {
		if parsed, err := strconv.Atoi(constants.DefaultListenPort); err == nil && parsed > 0 {
			listenPort = parsed
		}
	}
	if listenPort <= 0 || listenPort > 65535-expiryGuardProxyPortOffset {
		return 0, fmt.Errorf("no valid local expiry guard port derived from listen_port=%d", listenPort)
	}
	return listenPort + expiryGuardProxyPortOffset, nil
}

func validateExpiryGuardProxyPath(raw string) bool {
	if !strings.HasPrefix(raw, "/v1/") {
		return false
	}
	if strings.ContainsAny(raw, "?#\\ \t\r\n") || strings.Contains(raw, "..") {
		return false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return false
		}
	}
	return true
}

func validExpiryGuardProxyMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodPut, http.MethodPost, http.MethodDelete:
		return true
	default:
		return false
	}
}

// HandleExpiryGuardProxy forwards an authenticated guardwire request over the
// encrypted WS-RPC channel to the loopback arcway-expiry-guard listener.
// Guard secrets and AEAD/HMAC verification remain end-to-end between panel and guard.
func (h *ManageHandler) HandleExpiryGuardProxy(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-WS-RPC") != "1" || r.RemoteAddr != "ws-rpc" {
		writeError(w, http.StatusForbidden, "WS-RPC channel required")
		return
	}
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "Method not allowed")
		return
	}
	defer r.Body.Close()

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, maxExpiryGuardProxyBodyBytes+1))
	if err != nil {
		writeError(w, http.StatusBadRequest, "Failed to read proxy request")
		return
	}
	if len(rawBody) > maxExpiryGuardProxyBodyBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "Proxy request too large")
		return
	}

	var req expiryGuardProxyRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeError(w, http.StatusBadRequest, "Invalid JSON proxy request")
		return
	}
	req.Method = strings.ToUpper(strings.TrimSpace(req.Method))
	if !validExpiryGuardProxyMethod(req.Method) {
		writeError(w, http.StatusBadRequest, "Unsupported guard method")
		return
	}
	if !validateExpiryGuardProxyPath(req.Path) {
		writeError(w, http.StatusBadRequest, "Invalid guard path")
		return
	}
	if strings.TrimSpace(req.Timestamp) == "" || strings.TrimSpace(req.Nonce) == "" || strings.TrimSpace(req.Signature) == "" {
		writeError(w, http.StatusBadRequest, "Missing guard metadata headers")
		return
	}
	sealedBody, err := base64.StdEncoding.DecodeString(req.BodyB64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Invalid base64 guard payload")
		return
	}

	port, err := resolveLocalExpiryGuardPortFrom(h.listenPort, os.Getenv("ARCWAY_GUARD_LISTEN"), defaultExpiryGuardEnvFile)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	targetURL := fmt.Sprintf("http://127.0.0.1:%d%s", port, req.Path)
	guardReq, err := http.NewRequestWithContext(r.Context(), req.Method, targetURL, bytes.NewReader(sealedBody))
	if err != nil {
		writeError(w, http.StatusBadRequest, "Failed to construct guard request")
		return
	}
	guardReq.Header.Set("Content-Type", "application/octet-stream")
	guardReq.Header.Set(guardWireHeaderTimestamp, req.Timestamp)
	guardReq.Header.Set(guardWireHeaderNonce, req.Nonce)
	guardReq.Header.Set(guardWireHeaderSignature, req.Signature)
	guardReq.Header.Set(constants.HeaderUserAgent, constants.AgentUserAgent)

	resp, err := expiryGuardLoopbackClient.Do(guardReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, "Local expiry guard request failed: "+err.Error())
		return
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, maxExpiryGuardReplyBytes+1))
	if err != nil {
		writeError(w, http.StatusBadGateway, "Failed to read local expiry guard response")
		return
	}
	if len(respBody) > maxExpiryGuardReplyBytes {
		writeError(w, http.StatusBadGateway, "Local expiry guard response too large")
		return
	}

	writeJSON(w, http.StatusOK, expiryGuardProxyResponse{
		Status:  resp.StatusCode,
		BodyB64: base64.StdEncoding.EncodeToString(respBody),
	})
}
