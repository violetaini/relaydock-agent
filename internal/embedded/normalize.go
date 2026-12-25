package embedded

import (
	"encoding/json"
	"strings"
)

// NormalizeOutboundMapForModernXray upgrades deprecated/removed Xray outbound
// JSON shapes (legacy nested settings.vnext / settings.servers, singular
// freedom.noise, and outbound.proxySettings) into the flat Xray v26.12+ format
// that is also accepted by Xray v26.3+.
//
// It returns a deep-cloned map when changes are applied and leaves the input
// map untouched. Multi-entry legacy vnext/servers arrays are preserved untouched
// so caller validation can surface an explicit error instead of silently
// dropping secondary endpoints.
func NormalizeOutboundMapForModernXray(outbound map[string]any) map[string]any {
	if outbound == nil {
		return nil
	}
	raw, err := json.Marshal(outbound)
	if err != nil {
		return outbound
	}
	var cloned map[string]any
	if err := json.Unmarshal(raw, &cloned); err != nil {
		return outbound
	}
	if !normalizeOutboundObjectInPlace(cloned) {
		return outbound
	}
	return cloned
}

// NormalizeConfigJSONForModernXray normalizes every outbound in a full Xray
// JSON configuration document so existing on-disk configs from older Xray
// releases (e.g. v26.3.x / v26.11.x with settings.vnext or settings.servers)
// load cleanly on Xray v26.12.22+ without downtime.
func NormalizeConfigJSONForModernXray(jsonData []byte) []byte {
	var root map[string]any
	if err := json.Unmarshal(jsonData, &root); err != nil {
		return jsonData
	}
	outbounds, ok := root["outbounds"].([]any)
	if !ok || len(outbounds) == 0 {
		return jsonData
	}
	changed := false
	for _, entry := range outbounds {
		if ob, ok := entry.(map[string]any); ok {
			if normalizeOutboundObjectInPlace(ob) {
				changed = true
			}
		}
	}
	if !changed {
		return jsonData
	}
	encoded, err := json.Marshal(root)
	if err != nil {
		return jsonData
	}
	return encoded
}

func normalizeOutboundObjectInPlace(ob map[string]any) bool {
	if ob == nil {
		return false
	}
	changed := false

	// 1. Migrate removed outbound.proxySettings.tag -> streamSettings.sockopt.dialerProxy.
	if ps, ok := ob["proxySettings"].(map[string]any); ok {
		if tag, _ := ps["tag"].(string); strings.TrimSpace(tag) != "" {
			stream, _ := ob["streamSettings"].(map[string]any)
			if stream == nil {
				stream = map[string]any{}
				ob["streamSettings"] = stream
			}
			sockopt, _ := stream["sockopt"].(map[string]any)
			if sockopt == nil {
				sockopt = map[string]any{}
				stream["sockopt"] = sockopt
			}
			if existing, _ := sockopt["dialerProxy"].(string); strings.TrimSpace(existing) == "" {
				sockopt["dialerProxy"] = strings.TrimSpace(tag)
			}
			delete(ob, "proxySettings")
			changed = true
		} else if len(ps) == 0 {
			delete(ob, "proxySettings")
			changed = true
		}
	}

	protocol := strings.ToLower(strings.TrimSpace(asString(ob["protocol"])))
	settings, _ := ob["settings"].(map[string]any)
	if settings == nil {
		return changed
	}

	switch protocol {
	case "freedom":
		// Migrate removed singular freedom.noise -> noises[].
		if noise, ok := settings["noise"]; ok && noise != nil {
			if _, hasNoises := settings["noises"]; !hasNoises {
				settings["noises"] = []any{noise}
			}
			delete(settings, "noise")
			changed = true
		}

	case "vless", "vmess":
		if vnext, ok := settings["vnext"].([]any); ok && len(vnext) == 1 {
			if first, ok := vnext[0].(map[string]any); ok {
				users, _ := first["users"].([]any)
				if len(users) <= 1 {
					if _, hasAddr := settings["address"]; !hasAddr && first["address"] != nil {
						settings["address"] = first["address"]
					}
					if _, hasPort := settings["port"]; !hasPort && first["port"] != nil {
						settings["port"] = first["port"]
					}
					if len(users) == 1 {
						if u, ok := users[0].(map[string]any); ok {
							for k, v := range u {
								if k == "alterId" || k == "alterid" {
									// alterId was removed in modern VMess; omit when flattening.
									continue
								}
								if _, exists := settings[k]; !exists {
									settings[k] = v
								}
							}
						}
					}
					delete(settings, "vnext")
					changed = true
				}
			}
		}

	case "trojan", "shadowsocks", "socks", "http":
		if servers, ok := settings["servers"].([]any); ok && len(servers) == 1 {
			if first, ok := servers[0].(map[string]any); ok {
				users, hasUsers := first["users"].([]any)
				if !hasUsers || len(users) <= 1 {
					for k, v := range first {
						if k == "users" {
							continue
						}
						if protocol == "trojan" && k == "flow" {
							continue
						}
						if _, exists := settings[k]; !exists {
							settings[k] = v
						}
					}
					if len(users) == 1 {
						if u, ok := users[0].(map[string]any); ok {
							for k, v := range u {
								if _, exists := settings[k]; !exists {
									settings[k] = v
								}
							}
						}
					}
					delete(settings, "servers")
					changed = true
				}
			}
		}
	}

	return changed
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}
