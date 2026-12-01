package handler

import (
	"crypto/subtle"
	"net/http"
	"strings"
	"sync"

	"github.com/violetaini/relaydock-agent/internal/constants"
)

func constantTimeTokenEqual(provided, expected string) bool {
	if len(provided) != len(expected) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func SilentAuthMiddleware(token string, next http.Handler) http.Handler {
	h, _ := NewDynamicSilentAuthMiddleware(token, next)
	return h
}

// NewDynamicSilentAuthMiddleware returns an HTTP middleware whose expected token can be updated safely at runtime.
func NewDynamicSilentAuthMiddleware(initialToken string, next http.Handler) (http.Handler, func(string)) {
	var mu sync.RWMutex
	token := initialToken
	setToken := func(nextToken string) {
		mu.Lock()
		token = nextToken
		mu.Unlock()
	}
	middleware := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.RLock()
		expected := token
		mu.RUnlock()
		if !silentAuthenticate(r, expected) {
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					conn.Close()
					return
				}
			}
			return
		}
		next.ServeHTTP(w, r)
	})
	return middleware, setToken
}

func silentAuthenticate(r *http.Request, token string) bool {
	if !constants.IsAgentUserAgent(r.Header.Get(constants.HeaderUserAgent)) {
		return false
	}

	if token == "" {
		return true
	}

	value, ok := strings.CutPrefix(r.Header.Get(constants.HeaderAuthorization), constants.BearerPrefix)
	return ok && constantTimeTokenEqual(value, token)
}
