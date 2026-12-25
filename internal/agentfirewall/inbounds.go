package agentfirewall

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
)

// PortRule is one public host-firewall allowance derived from an Xray inbound.
type PortRule struct {
	Protocol string
	Port     uint16
}

func RulesFromFile(path string) ([]PortRule, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return RulesFromReader(file)
}

// RulesFromReader ignores API and loopback-only listeners so management
// sockets are never exposed while reconciling public inbound ports.
func RulesFromReader(reader io.Reader) ([]PortRule, error) {
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	var config struct {
		Inbounds []map[string]interface{} `json:"inbounds"`
	}
	if err := decoder.Decode(&config); err != nil {
		return nil, fmt.Errorf("parse Xray config: %w", err)
	}

	unique := make(map[PortRule]struct{})
	for index, inbound := range config.Inbounds {
		if !isPublicInbound(inbound) {
			continue
		}
		ports, err := inboundPorts(inbound["port"])
		if err != nil {
			return nil, fmt.Errorf("inbound %d: %w", index, err)
		}
		if len(ports) == 0 {
			continue
		}
		for _, protocol := range inboundTransports(inbound) {
			for _, port := range ports {
				unique[PortRule{Protocol: protocol, Port: port}] = struct{}{}
			}
		}
	}

	rules := make([]PortRule, 0, len(unique))
	for rule := range unique {
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool {
		if rules[i].Protocol != rules[j].Protocol {
			return rules[i].Protocol < rules[j].Protocol
		}
		return rules[i].Port < rules[j].Port
	})
	return rules, nil
}

func isPublicInbound(inbound map[string]interface{}) bool {
	tag, _ := inbound["tag"].(string)
	if strings.EqualFold(strings.TrimSpace(tag), "api") {
		return false
	}

	listen, _ := inbound["listen"].(string)
	listen = strings.TrimSpace(strings.Trim(listen, "[]"))
	if listen == "" {
		return true
	}
	if strings.EqualFold(listen, "localhost") {
		return false
	}
	ip := net.ParseIP(strings.Split(listen, "%")[0])
	return ip == nil || !ip.IsLoopback()
}

func inboundPorts(raw interface{}) ([]uint16, error) {
	if raw == nil {
		return nil, nil
	}
	if s, ok := raw.(string); ok {
		s = strings.TrimSpace(s)
		if s == "" {
			return nil, nil
		}
		if strings.ContainsAny(s, ",-") {
			var out []uint16
			for _, seg := range strings.Split(s, ",") {
				seg = strings.TrimSpace(seg)
				if seg == "" {
					continue
				}
				if loStr, hiStr, isRange := strings.Cut(seg, "-"); isRange {
					lo, err1 := strconv.ParseInt(strings.TrimSpace(loStr), 10, 32)
					hi, err2 := strconv.ParseInt(strings.TrimSpace(hiStr), 10, 32)
					if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
						return nil, fmt.Errorf("unsupported listening port range %q", seg)
					}
					if hi-lo > 1024 {
						return nil, fmt.Errorf("listening port range %q exceeds maximum span", seg)
					}
					for p := lo; p <= hi; p++ {
						out = append(out, uint16(p))
					}
					continue
				}
				parsed, err := strconv.ParseInt(seg, 10, 32)
				if err != nil || parsed < 1 || parsed > 65535 {
					return nil, fmt.Errorf("unsupported listening port %q", seg)
				}
				out = append(out, uint16(parsed))
			}
			return out, nil
		}
	}
	port, ok, err := inboundPort(raw)
	if err != nil || !ok {
		return nil, err
	}
	return []uint16{port}, nil
}

func inboundPort(raw interface{}) (uint16, bool, error) {
	if raw == nil {
		return 0, false, nil
	}
	var value int64
	switch typed := raw.(type) {
	case json.Number:
		parsed, err := strconv.ParseInt(typed.String(), 10, 32)
		if err != nil {
			return 0, false, fmt.Errorf("invalid listening port %q", typed.String())
		}
		value = parsed
	case float64:
		value = int64(typed)
		if float64(value) != typed {
			return 0, false, fmt.Errorf("invalid listening port %v", typed)
		}
	case string:
		parsed, err := strconv.ParseInt(strings.TrimSpace(typed), 10, 32)
		if err != nil {
			return 0, false, fmt.Errorf("unsupported listening port %q", typed)
		}
		value = parsed
	default:
		return 0, false, fmt.Errorf("invalid listening port type %T", raw)
	}
	if value < 1 || value > 65535 {
		return 0, false, fmt.Errorf("listening port %d is outside 1-65535", value)
	}
	return uint16(value), true, nil
}

func inboundTransports(inbound map[string]interface{}) []string {
	protocol := strings.ToLower(strings.TrimSpace(stringValue(inbound["protocol"])))
	settings, _ := inbound["settings"].(map[string]interface{})

	switch protocol {
	case "chitanda":
		return []string{"tcp", "udp"}
	case "wireguard", "hysteria", "hysteria2", "hy2", "tsubasa":
		return []string{"udp"}
	case "dokodemo-door", "tunnel":
		return parseNetworkList(stringValue(settings["network"]), "tcp")
	case "shadowsocks":
		return parseNetworkList(stringValue(settings["network"]), "tcp")
	case "socks", "mixed":
		if enabled, _ := settings["udp"].(bool); enabled {
			return []string{"tcp", "udp"}
		}
	}

	streamSettings, _ := inbound["streamSettings"].(map[string]interface{})
	network := strings.ToLower(strings.TrimSpace(stringValue(streamSettings["network"])))
	switch network {
	case "kcp", "mkcp", "quic", "hysteria", "hysteria2", "hy2":
		return []string{"udp"}
	default:
		return []string{"tcp"}
	}
}

func parseNetworkList(value, fallback string) []string {
	value = strings.ToLower(strings.TrimSpace(value))
	if value == "" {
		value = fallback
	}
	seen := make(map[string]bool)
	for _, part := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == '|' || r == ' ' || r == ';'
	}) {
		if part == "tcp" || part == "udp" {
			seen[part] = true
		}
	}
	result := make([]string, 0, 2)
	if seen["tcp"] {
		result = append(result, "tcp")
	}
	if seen["udp"] {
		result = append(result, "udp")
	}
	if len(result) == 0 {
		return []string{fallback}
	}
	return result
}

func stringValue(value interface{}) string {
	result, _ := value.(string)
	return result
}
