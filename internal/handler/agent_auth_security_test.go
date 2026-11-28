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
