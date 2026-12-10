package handler

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const PathPortableWSS = "/api/child/wss/site"

type portableWSSConfig struct {
	Domain        string         `json:"domain"`
	CertificateID int64          `json:"certificate_id"`
	CertPEM       string         `json:"cert_pem"`
	KeyPEM        string         `json:"key_pem"`
	SiteType      string         `json:"site_type"`
	SiteValue     string         `json:"site_value"`
	Routes        map[string]int `json:"routes"`
}

type portableWSSState struct {
	domain        string
	certificateID int64
	certificate   tls.Certificate
	site          http.Handler
	routes        map[string]http.Handler
}

type PortableWSS struct {
	directory string
	address   string
	mu        sync.Mutex
	server    *http.Server
	state     atomic.Pointer[portableWSSState]
}

func NewPortableWSS(directory string) *PortableWSS {
	return &PortableWSS{directory: directory, address: ":443"}
}

func (s *PortableWSS) Restore() error {
	data, err := os.ReadFile(filepath.Join(s.directory, "wss-site.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var config portableWSSConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return err
	}
	return s.apply(config, false, false)
}

func (s *PortableWSS) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.server != nil {
		_ = s.server.Close()
		s.server = nil
	}
}

func (s *PortableWSS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	state := s.state.Load()
	host := r.Host
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	if state == nil || !strings.EqualFold(host, state.domain) {
		http.NotFound(w, r)
		return
	}
	if target := state.routes[r.URL.Path]; target != nil && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		target.ServeHTTP(w, r)
		return
	}
	if r.Header.Get("Upgrade") != "" {
		http.NotFound(w, r)
		return
	}
	state.site.ServeHTTP(w, r)
}

func (s *PortableWSS) apply(config portableWSSConfig, validateOnly, persist bool) error {
	state, err := s.build(config, persist)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var listener net.Listener
	if s.server == nil {
		listener, err = hostPortProbe.Listen(context.Background(), "tcp", s.address)
		if err != nil {
			return fmt.Errorf("listen for WSS on %s: %w", s.address, err)
		}
	}
	if validateOnly {
		if listener != nil {
			_ = listener.Close()
		}
		return nil
	}
	if persist {
		err := writeInboundMutationFenceFileAtomic(filepath.Join(s.directory, "wss-site.json"), config)
		var durabilityErr *inboundMutationFenceDurabilityError
		if errors.As(err, &durabilityErr) {
			log.Printf("[WSS] Site configuration written with a directory sync error: %v", err)
		} else if err != nil {
			if listener != nil {
				_ = listener.Close()
			}
			return err
		}
	}
	s.state.Store(state)
	if listener != nil {
		server := &http.Server{
			Addr:    listener.Addr().String(),
			Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
			TLSConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
				GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
					return &s.state.Load().certificate, nil
				},
			},
		}
		s.server = server
		go func() {
			if err := server.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[WSS] HTTPS stopped: %v", err)
				s.mu.Lock()
				if s.server == server {
					s.server = nil
				}
				s.mu.Unlock()
			}
		}()
	}
	return nil
}

func (s *PortableWSS) build(config portableWSSConfig, checkDates bool) (*portableWSSState, error) {
	domain := strings.ToLower(strings.TrimSpace(config.Domain))
	cert, err := tls.X509KeyPair([]byte(config.CertPEM), []byte(config.KeyPEM))
	if err != nil || cert.Leaf == nil || config.CertificateID <= 0 {
		return nil, errors.New("a valid certificate and its private key are required")
	}
	now := time.Now()
	if domain == "" || cert.Leaf.VerifyHostname(domain) != nil ||
		(checkDates && (now.Before(cert.Leaf.NotBefore) || !now.Before(cert.Leaf.NotAfter))) {
		return nil, errors.New("certificate is expired, not yet valid, or does not cover the WSS hostname")
	}
	site, err := s.buildSite(domain, config.SiteType, config.SiteValue)
	if err != nil {
		return nil, err
	}
	state := &portableWSSState{domain: domain, certificateID: config.CertificateID, certificate: cert, site: site, routes: make(map[string]http.Handler, len(config.Routes))}
	for path, port := range config.Routes {
		if path == "/" || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#\\\r\n") || port < 11000 || port > 19999 {
			return nil, errors.New("invalid managed WebSocket path or local port")
		}
		target := &url.URL{Scheme: "http", Host: "127.0.0.1:" + strconv.Itoa(port)}
		state.routes[path] = newPortableProxy(target, true)
	}
	return state, nil
}

func (s *PortableWSS) buildSite(domain, kind, value string) (http.Handler, error) {
	switch kind {
	case "proxy":
		target, err := url.Parse(value)
		if err != nil || (target.Scheme != "http" && target.Scheme != "https") || target.Hostname() == "" ||
			target.User != nil || target.Fragment != "" || strings.EqualFold(target.Hostname(), domain) {
			return nil, errors.New("site proxy requires a separate HTTP or HTTPS origin")
		}
		return newPortableProxy(target, false), nil
	case "", "static":
		if value == "" {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					http.NotFound(w, r)
					return
				}
				http.ServeContent(w, r, "index.html", time.Time{}, strings.NewReader("<!doctype html><html lang=en><title>Welcome</title><h1>Welcome</h1></html>"))
			}), nil
		}
		subdir := filepath.FromSlash(value)
		if !filepath.IsLocal(subdir) || strings.Contains(value, "\\") {
			return nil, errors.New("static path must be relative to the Agent's site directory")
		}
		base := filepath.Join(s.directory, "site")
		root, err := openPortableSiteRoot(base)
		if err != nil {
			return nil, fmt.Errorf("open static site: %w", err)
		}
		info, err := root.Stat(filepath.Join(subdir, "index.html"))
		_ = root.Close()
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("static site directory must contain index.html")
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			root, err := openPortableSiteRoot(base)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			defer root.Close()
			sub, err := fs.Sub(root.FS(), filepath.ToSlash(subdir))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			http.FileServerFS(sub).ServeHTTP(w, r)
		}), nil
	default:
		return nil, errors.New("site type must be static or proxy")
	}
}

func openPortableSiteRoot(path string) (*os.Root, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("static site root must be a local directory")
	}
	return os.OpenRoot(path)
}

var portableProxyTransport = func() *http.Transport {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.ResponseHeaderTimeout = 15 * time.Second
	return transport
}()

func newPortableProxy(target *url.URL, websocket bool) http.Handler {
	return &httputil.ReverseProxy{
		Transport: portableProxyTransport,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(target)
			if websocket {
				p.Out.Host = p.In.Host
				if host, _, err := net.SplitHostPort(p.Out.Host); err == nil {
					p.Out.Host = host
				}
				p.SetXForwarded()
			}
		},
	}
}

func (h *ManageHandler) PortableWSSHandler(site *PortableWSS) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.RemoteAddr != "ws-rpc" || !h.authenticate(r) {
			writeError(w, http.StatusUnauthorized, "encrypted Agent RPC required")
			return
		}
		if r.Method == http.MethodGet {
			result := map[string]any{"success": true, "certificate_id": 0}
			if state := site.state.Load(); state != nil {
				result["certificate_id"] = state.certificateID
				result["domain"] = state.domain
				result["fingerprint"] = fmt.Sprintf("%x", sha256.Sum256(state.certificate.Certificate[0]))
			}
			writeJSON(w, http.StatusOK, result)
			return
		}
		if r.Method != http.MethodPost {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var request struct {
			portableWSSConfig
			ValidateOnly bool `json:"validate_only"`
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&request); err != nil {
			writeError(w, http.StatusBadRequest, "invalid WSS site configuration")
			return
		}
		if err := site.apply(request.portableWSSConfig, request.ValidateOnly, true); err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"success": true})
	}
}
