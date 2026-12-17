package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/violetaini/relaydock-agent/internal/constants"
)

func TestHandleExpiryGuardProxyForwardsSealedPayloadOverWSRPC(t *testing.T) {
	var seenMethod, seenPath, seenTS, seenNonce, seenSig, seenUA string
	var seenBody []byte
	guard := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenMethod = r.Method
		seenPath = r.URL.Path
		seenTS = r.Header.Get(guardWireHeaderTimestamp)
		seenNonce = r.Header.Get(guardWireHeaderNonce)
		seenSig = r.Header.Get(guardWireHeaderSignature)
		seenUA = r.Header.Get(constants.HeaderUserAgent)
		seenBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"client_expiry":true,"durable":true}`))
	}))
	defer guard.Close()

	_, portStr, err := net.SplitHostPort(guard.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARCWAY_GUARD_LISTEN", ":"+portStr)

	mh := &ManageHandler{}
	payload, _ := json.Marshal(expiryGuardProxyRequest{
		Method:    "get",
		Path:      "/v1/capabilities",
		Timestamp: "1700000000",
		Nonce:     "nonce-1234567890123456",
		Signature: "sig-value",
		BodyB64:   base64.StdEncoding.EncodeToString([]byte("sealed-bytes")),
	})

	// Reject non-WS-RPC HTTP requests.
	httpReq := httptest.NewRequest(http.MethodPost, constants.PathChildExpiryGuardProxy, bytes.NewReader(payload))
	httpRec := httptest.NewRecorder()
	mh.HandleExpiryGuardProxy(httpRec, httpReq)
	if httpRec.Code != http.StatusForbidden {
		t.Fatalf("non-WS-RPC status=%d want=%d", httpRec.Code, http.StatusForbidden)
	}

	// Reject path traversal.
	badPayload, _ := json.Marshal(expiryGuardProxyRequest{
		Method:    "GET",
		Path:      "/v1/../etc/passwd",
		Timestamp: "1700000000",
		Nonce:     "nonce-1234567890123456",
		Signature: "sig-value",
		BodyB64:   "",
	})
	badReq := httptest.NewRequest(http.MethodPost, constants.PathChildExpiryGuardProxy, bytes.NewReader(badPayload))
	badReq.Header.Set("X-WS-RPC", "1")
	badReq.RemoteAddr = "ws-rpc"
	badRec := httptest.NewRecorder()
	mh.HandleExpiryGuardProxy(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("path traversal status=%d want=%d", badRec.Code, http.StatusBadRequest)
	}

	// Valid WS-RPC forward.
	rpcReq := httptest.NewRequest(http.MethodPost, constants.PathChildExpiryGuardProxy, bytes.NewReader(payload))
	rpcReq.Header.Set("X-WS-RPC", "1")
	rpcReq.RemoteAddr = "ws-rpc"
	rpcRec := httptest.NewRecorder()
	mh.HandleExpiryGuardProxy(rpcRec, rpcReq)
	if rpcRec.Code != http.StatusOK {
		t.Fatalf("valid proxy status=%d body=%s", rpcRec.Code, rpcRec.Body.String())
	}

	var resp expiryGuardProxyResponse
	if err := json.Unmarshal(rpcRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal proxy response: %v", err)
	}
	if resp.Status != http.StatusAccepted {
		t.Fatalf("proxied guard status=%d want=%d", resp.Status, http.StatusAccepted)
	}
	decodedBody, err := base64.StdEncoding.DecodeString(resp.BodyB64)
	if err != nil {
		t.Fatalf("decode guard body: %v", err)
	}
	if string(decodedBody) != `{"client_expiry":true,"durable":true}` {
		t.Fatalf("unexpected proxied guard body: %s", string(decodedBody))
	}
	if seenMethod != http.MethodGet || seenPath != "/v1/capabilities" || seenTS != "1700000000" || seenNonce != "nonce-1234567890123456" || seenSig != "sig-value" || seenUA != constants.AgentUserAgent || string(seenBody) != "sealed-bytes" {
		t.Fatalf("guard received unexpected request: method=%q path=%q ts=%q nonce=%q sig=%q ua=%q body=%q", seenMethod, seenPath, seenTS, seenNonce, seenSig, seenUA, string(seenBody))
	}
}

func TestResolveLocalExpiryGuardPortFallback(t *testing.T) {
	missingEnv := filepath.Join(t.TempDir(), "missing.env")
	port, err := resolveLocalExpiryGuardPortFrom(24100, "", missingEnv)
	if err != nil || port != 24101 {
		t.Fatalf("port=%d err=%v want=24101", port, err)
	}
}
