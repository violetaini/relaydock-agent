package handler

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestPortableWSSHTTPSAndWebSocket(t *testing.T) {
	const domain = "site.example.test"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{domain},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("test certificate was not trusted")
	}
	clientTLS := &tls.Config{RootCAs: roots, ServerName: domain}
	upgrader := websocket.Upgrader{}
	backend := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		kind, data, err := conn.ReadMessage()
		if err == nil {
			_ = conn.WriteMessage(kind, data)
		}
	})}
	var listener net.Listener
	var port int
	for port = 11000; port <= 19999; port++ {
		listener, err = net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err == nil {
			break
		}
	}
	if listener == nil {
		t.Fatal("no managed WebSocket port available", err)
	}
	defer backend.Close()
	go backend.Serve(listener)

	directory := t.TempDir()
	site := NewPortableWSS(directory)
	site.address = "127.0.0.1:0"
	defer site.Close()
	config := portableWSSConfig{Domain: domain, CertificateID: 1, CertPEM: string(certPEM),
		KeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})),
		Routes: map[string]int{"/stream": port}}
	if err := site.apply(config, true, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(directory, "wss-site.json")); !os.IsNotExist(err) || site.server != nil {
		t.Fatalf("preflight created a live configuration: %v", err)
	}
	if err := site.apply(config, false, true); err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{TLSClientConfig: clientTLS}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	assertPage := func(address, path, upgrade string, status int, content string) {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, "https://"+address+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = domain
		if upgrade != "" {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", upgrade)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != status || !strings.Contains(string(data), content) {
			t.Fatalf("%s returned %d, %q, %v", path, res.StatusCode, data, err)
		}
	}
	address := site.server.Addr
	assertPage(address, "/", "", http.StatusOK, "Welcome")
	assertPage(address, "/stream", "", http.StatusNotFound, "")
	ws := websocket.Dialer{TLSClientConfig: clientTLS, HandshakeTimeout: 5 * time.Second}
	conn, _, err := ws.Dial("wss://"+address+"/stream", http.Header{"Host": {domain}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := conn.WriteMessage(websocket.TextMessage, []byte("round trip")); err != nil {
		t.Fatal(err)
	}
	if _, data, err := conn.ReadMessage(); err != nil || string(data) != "round trip" {
		t.Fatalf("WebSocket response: %q, %v", data, err)
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "origin "+r.URL.Path)
	}))
	defer origin.Close()
	config.SiteType, config.SiteValue = "proxy", origin.URL
	if err := site.apply(config, false, true); err != nil {
		t.Fatal(err)
	}
	assertPage(address, "/about", "", http.StatusOK, "origin /about")
	assertPage(address, "/about", "websocket", http.StatusNotFound, "")

	staticRoot := filepath.Join(directory, "site", "portal")
	if err := os.MkdirAll(staticRoot, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(staticRoot, "index.html"), []byte("static portal"), 0600); err != nil {
		t.Fatal(err)
	}
	config.SiteType, config.SiteValue = "static", "portal"
	if err := site.apply(config, false, true); err != nil {
		t.Fatal(err)
	}
	assertPage(address, "/", "", http.StatusOK, "static portal")
	config.SiteValue = "../"
	if err := site.apply(config, false, true); err == nil {
		t.Fatal("expected an invalid site path to be rejected")
	}
	assertPage(address, "/", "", http.StatusOK, "static portal")
	site.Close()
	restored := NewPortableWSS(directory)
	restored.address = "127.0.0.1:0"
	if err := restored.Restore(); err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	assertPage(restored.server.Addr, "/", "", http.StatusOK, "static portal")
}
