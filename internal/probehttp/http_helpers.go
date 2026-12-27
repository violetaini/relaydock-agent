package probehttp

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"os"
	"strings"

	"github.com/violetaini/relaydock-agent/internal/constants"
	"github.com/violetaini/relaydock-agent/internal/util"
	"github.com/violetaini/relaydock-agent/internal/version"
)

func AuthenticateBearer(r *http.Request, expectedToken string) bool {
	if r.Header.Get("X-WS-RPC") == "1" && r.RemoteAddr == "ws-rpc" {
		return true
	}
	if expectedToken == "" {
		return false
	}
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.HasPrefix(auth, prefix) {
		return false
	}
	provided := auth[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expectedToken)) == 1
}

func WriteJSON(w http.ResponseWriter, statusCode int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(data)
}

func WriteError(w http.ResponseWriter, statusCode int, message string) {
	WriteJSON(w, statusCode, map[string]interface{}{
		"success": false,
		"error":   message,
	})
}

func SSEEvent(w http.ResponseWriter, flusher http.Flusher, data interface{}) {
	encoded, err := json.Marshal(data)
	if err != nil {
		return
	}
	_, _ = w.Write([]byte("data: "))
	_, _ = w.Write(encoded)
	_, _ = w.Write([]byte("\n\n"))
	flusher.Flush()
}

func BuildSystemInfo(xrayMode string, supportsUninstallV2 bool) map[string]interface{} {
	info := map[string]interface{}{
		"success":       true,
		"agent_version": version.Version,
		"agent_edition": version.Edition,
		"capabilities": map[string]bool{
			constants.CapabilityAgentUninstallV2:       supportsUninstallV2,
			constants.CapabilityXrayVersionSelectV1:    !util.IsPortableAgent() && version.Edition != "lite",
			constants.CapabilityXrayAuthorizationV2:    version.Edition != "lite",
			constants.CapabilityWireGuardPeerUsersV1:   strings.EqualFold(xrayMode, "embedded") && version.Edition != "lite",
			constants.CapabilityLimiterDeniedV1:        version.Edition != "lite",
			constants.CapabilityForwardingSpeedLimitV1: strings.EqualFold(xrayMode, "embedded") && version.Edition != "lite",
		},
	}

	if hostname, err := os.Hostname(); err == nil {
		info["hostname"] = hostname
	}

	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		parts := strings.Fields(string(data))
		if len(parts) > 0 {
			info["uptime"] = parts[0]
		}
	}

	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		memInfo := make(map[string]string)
		lines := strings.Split(string(data), "\n")
		for _, line := range lines {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				key := strings.TrimSpace(parts[0])
				value := strings.TrimSpace(parts[1])
				if key == "MemTotal" || key == "MemFree" || key == "MemAvailable" {
					memInfo[key] = value
				}
			}
		}
		info["memory"] = memInfo
	}

	if data, err := os.ReadFile("/proc/loadavg"); err == nil {
		info["loadavg"] = strings.TrimSpace(string(data))
	}

	return info
}

func NewProbeMux(token, xrayMode string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc(constants.PathChildSystemInfo, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			WriteError(w, http.StatusMethodNotAllowed, "Method not allowed")
			return
		}
		if !AuthenticateBearer(r, token) {
			WriteError(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		WriteJSON(w, http.StatusOK, BuildSystemInfo(xrayMode, false))
	})
	mux.HandleFunc(constants.PathChildAgentUpgradeStream, func(w http.ResponseWriter, r *http.Request) {
		HandleAgentUpgradeStream(w, r, token, DefaultAgentUpgradeReleaseResolver)
	})
	return mux
}
