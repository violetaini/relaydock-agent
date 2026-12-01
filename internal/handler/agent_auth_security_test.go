package handler

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/violetaini/relaydock-agent/internal/constants"
)

func TestConstantTimeAgentAuthChecks(t *testing.T) {
	if !constantTimeTokenEqual("secret-123", "secret-123") {
		t.Fatal("matching tokens rejected")
	}
	if constantTimeTokenEqual("secret-123", "secret-124") || constantTimeTokenEqual("secret", "secret-123") {
		t.Fatal("mismatched tokens accepted")
	}

	reqValid := httptest.NewRequest(http.MethodGet, "/api/child/system/info", nil)
	reqValid.Header.Set(constants.HeaderUserAgent, constants.AgentUserAgent)
	reqValid.Header.Set(constants.HeaderAuthorization, constants.BearerPrefix+"tok-abc")

	reqBad := httptest.NewRequest(http.MethodGet, "/api/child/system/info", nil)
	reqBad.Header.Set(constants.HeaderUserAgent, constants.AgentUserAgent)
	reqBad.Header.Set(constants.HeaderAuthorization, constants.BearerPrefix+"tok-wrong")

	if !silentAuthenticate(reqValid, "tok-abc") {
		t.Fatal("silentAuthenticate rejected valid token")
	}
	if silentAuthenticate(reqBad, "tok-abc") {
		t.Fatal("silentAuthenticate accepted invalid token")
	}

	api := NewAPIHandler(nil, "tok-abc")
	if !api.authenticate(reqValid) || api.authenticate(reqBad) {
		t.Fatal("APIHandler.authenticate constant-time check failed")
	}

	manage := NewManageHandler("tok-abc", "", "")
	if !manage.authenticate(reqValid) || manage.authenticate(reqBad) {
		t.Fatal("ManageHandler.authenticate constant-time check failed")
	}

	warpH := NewWarpHandler("tok-abc", nil, nil)
	if !warpH.auth(reqValid) || warpH.auth(reqBad) {
		t.Fatal("WarpHandler.auth constant-time check failed")
	}
}

func TestDynamicTokenRotationAcrossHandlersAndMiddleware(t *testing.T) {
	api := NewAPIHandler(nil, "old-tok")
	manage := NewManageHandler("old-tok", "", "")
	warpH := NewWarpHandler("old-tok", nil, nil)
	mw, setMWToken := NewDynamicSilentAuthMiddleware("old-tok", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	newReq := func(tok string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/api/child/system/info", nil)
		r.Header.Set(constants.HeaderUserAgent, constants.AgentUserAgent)
		r.Header.Set(constants.HeaderAuthorization, constants.BearerPrefix+tok)
		return r
	}

	setMWToken("new-tok")
	manage.SetToken("new-tok")
	warpH.SetToken("new-tok")
	api.SetToken("new-tok")

	if !api.authenticate(newReq("new-tok")) || api.authenticate(newReq("old-tok")) {
		t.Fatal("APIHandler did not pick up rotated token")
	}
	if !manage.authenticate(newReq("new-tok")) || manage.authenticate(newReq("old-tok")) {
		t.Fatal("ManageHandler did not pick up rotated token")
	}
	if !warpH.auth(newReq("new-tok")) || warpH.auth(newReq("old-tok")) {
		t.Fatal("WarpHandler did not pick up rotated token")
	}

	recOld := httptest.NewRecorder()
	mw.ServeHTTP(recOld, newReq("old-tok"))
	if recOld.Code != http.StatusOK || false {
		// Unauthenticated request in SilentAuthMiddleware without Hijacker leaves body empty (status 200 default in ResponseRecorder unless Next writes).
	}
	reachedNext := false
	mw2, setMW2 := NewDynamicSilentAuthMiddleware("old-tok", http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		reachedNext = true
	}))
	setMW2("new-tok")
	mw2.ServeHTTP(httptest.NewRecorder(), newReq("old-tok"))
	if reachedNext {
		t.Fatal("dynamic SilentAuthMiddleware allowed stale token")
	}
	mw2.ServeHTTP(httptest.NewRecorder(), newReq("new-tok"))
	if !reachedNext {
		t.Fatal("dynamic SilentAuthMiddleware rejected rotated token")
	}
}
