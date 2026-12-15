package agent

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/violetaini/relaydock-agent/internal/constants"
)

func TestProbeUpgradeMessage(t *testing.T) {
	call := WSRPCCallPayload{RequestID: "u1", Stream: true, Method: http.MethodPost, Path: constants.PathChildAgentUpgradeStream}
	raw, err := json.Marshal(call)
	if err != nil || !allowProbeMessage(WSMsgTypeRPCCall, raw, true) || allowProbeMessage(WSMsgTypeRPCCall, raw, false) {
		t.Fatal("only encrypted upgrade messages should be allowed")
	}
	for _, change := range []func(*WSRPCCallPayload){
		func(p *WSRPCCallPayload) { p.Stream = false },
		func(p *WSRPCCallPayload) { p.Path = constants.PathChildSystemInfo },
		func(p *WSRPCCallPayload) { p.Method = http.MethodGet },
		func(p *WSRPCCallPayload) { p.Query = "extra=1" },
		func(p *WSRPCCallPayload) { p.Body = json.RawMessage("{}") },
		func(p *WSRPCCallPayload) { p.RequestID = "" },
	} {
		bad := call
		change(&bad)
		raw, err := json.Marshal(bad)
		if err != nil || allowProbeMessage(WSMsgTypeRPCCall, raw, true) {
			t.Fatalf("unexpected probe RPC accepted: %s", raw)
		}
	}
}
