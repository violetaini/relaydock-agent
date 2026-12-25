package handler

import (
	"encoding/json"
	"net/http"
	"runtime"

	chitandaserver "github.com/violetaini/chitanda/pkg/server"
	"github.com/violetaini/relaydock-agent/internal/embedded"
	"github.com/xtls/xray-core/proxy/tsubasa"
)

// ProtocolTelemetryResponse reports active CPU SIMD/VAES acceleration kernels
// and live Tsubasa user/path metrics for RelayDock panel observability.
type ProtocolTelemetryResponse struct {
	Success           bool               `json:"success"`
	Arch              string             `json:"arch"`
	ChitandaFECKernel string             `json:"chitanda_fec_kernel"`
	ChitandaQUICCC    string             `json:"chitanda_quic_cc"`
	TsubasaInbounds   []TsubasaInbMetric `json:"tsubasa_inbounds,omitempty"`
}

type TsubasaInbMetric struct {
	Tag   string             `json:"tag"`
	Users []TsubasaUserEntry `json:"users"`
}

type TsubasaUserEntry struct {
	Name       string `json:"name"`
	Sessions   int    `json:"sessions"`
	Flows      int    `json:"flows"`
	FromClient uint64 `json:"from_client"`
	ToClient   uint64 `json:"to_client"`
}

// HandleProtocolTelemetry returns hardware acceleration capabilities and live
// Tsubasa session/flow telemetry from the embedded Xray instance.
func (h *ManageHandler) HandleProtocolTelemetry(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	resp := ProtocolTelemetryResponse{
		Success:           true,
		Arch:              runtime.GOARCH,
		ChitandaFECKernel: chitandaserver.ActiveFECKernel(),
		ChitandaQUICCC:    "bbr",
	}

	if h.embeddedXray != nil && h.embeddedXray.IsRunning() {
		if inst := h.embeddedXray.Instance(); inst != nil && inst.Inbound != nil {
			handlers := inst.Inbound.ListHandlers(r.Context())
			for _, ih := range handlers {
				if ih == nil {
					continue
				}
				if ts, ok := ih.Proxy.(*tsubasa.InboundHandler); ok {
					entry := TsubasaInbMetric{Tag: ih.Tag}
					for _, u := range ts.UserStats() {
						entry.Users = append(entry.Users, TsubasaUserEntry{
							Name:       u.Name,
							Sessions:   u.Sessions,
							Flows:      u.Flows,
							FromClient: u.FromClient,
							ToClient:   u.ToClient,
						})
					}
					resp.TsubasaInbounds = append(resp.TsubasaInbounds, entry)
				}
			}
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

var _ = embedded.New
