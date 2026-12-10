package agent

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/violetaini/relaydock-agent/internal/util"
)

func readOpenWrtWANAddresses(ctx context.Context) (string, string) {
	if runtime.GOOS != "linux" || !util.IsPortableAgent() {
		return "", ""
	}
	if _, err := os.Stat("/etc/openwrt_release"); err != nil {
		return "", ""
	}
	for _, bin := range []string{"/bin/ubus", "/sbin/ubus", "/usr/bin/ubus"} {
		if info, err := os.Stat(bin); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		data, err := exec.CommandContext(ctx, bin, "-S", "call", "network.interface", "dump").Output()
		if err != nil {
			return "", ""
		}
		return parseOpenWrtWANAddresses(data)
	}
	return "", ""
}

type openWrtWANAddress struct {
	Address   string `json:"address"`
	Preferred *int64 `json:"preferred"`
}

type openWrtWANRoute struct {
	Target string  `json:"target"`
	Mask   int     `json:"mask"`
	Metric *uint32 `json:"metric"`
	Table  uint32  `json:"table"`
}

type openWrtInterface struct {
	Name   string              `json:"interface"`
	Device string              `json:"l3_device"`
	Up     bool                `json:"up"`
	Proto  string              `json:"proto"`
	Metric uint32              `json:"metric"`
	IPv4   []openWrtWANAddress `json:"ipv4-address"`
	IPv6   []openWrtWANAddress `json:"ipv6-address"`
	Routes []openWrtWANRoute   `json:"route"`
}

var openWrtNonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("3fff::/20"),
}

var openWrtIPv6Global = netip.MustParsePrefix("2000::/3")

func parseOpenWrtWANAddresses(data []byte) (string, string) {
	var dump struct {
		Interfaces []openWrtInterface `json:"interface"`
	}
	if json.Unmarshal(data, &dump) != nil {
		return "", ""
	}
	return openWrtUplinkAddress(dump.Interfaces, true), openWrtUplinkAddress(dump.Interfaces, false)
}

func openWrtUplinkAddress(interfaces []openWrtInterface, ipv4 bool) string {
	target := "::"
	if ipv4 {
		target = "0.0.0.0"
	}
	// DHCPv6 may attach to wan, wan6, or the dynamic wan_6 interface created by PPPoE.
	standardOrder := map[string]int{"wan": 0, "wan6": 1, "wan_6": 2}
	bestOrder := len(standardOrder) + 1
	var bestMetric uint32
	var foundDefault bool
	var selected []openWrtWANAddress
	var device string
	for _, iface := range interfaces {
		if !iface.Up || !isOpenWrtUplinkProtocol(iface.Proto) {
			continue
		}
		addresses := iface.IPv6
		if ipv4 {
			addresses = iface.IPv4
		}
		order, standard := standardOrder[iface.Name]
		if !standard {
			order = len(standardOrder)
		}
		if !foundDefault && standard && order < bestOrder && firstOpenWrtPublicAddress(addresses, ipv4) != "" {
			selected, bestOrder = addresses, order
		}
		for _, route := range iface.Routes {
			if route.Target != target || route.Mask != 0 || (route.Table != 0 && route.Table != 254) {
				continue
			}
			metric := iface.Metric
			if route.Metric != nil {
				metric = *route.Metric
			}
			if !foundDefault || metric < bestMetric || (metric == bestMetric && order < bestOrder) {
				selected, bestMetric, bestOrder, foundDefault = addresses, metric, order, true
				device = iface.Device
			}
		}
	}
	address := firstOpenWrtPublicAddress(selected, ipv4)
	if address != "" || ipv4 || device == "" {
		return address
	}
	// A PPPoE WAN and its DHCPv6 alias can split the default route and the global address.
	for _, iface := range interfaces {
		if iface.Up && iface.Device == device && iface.Proto == "dhcpv6" {
			if address := firstOpenWrtPublicAddress(iface.IPv6, false); address != "" {
				return address
			}
		}
	}
	return ""
}

func isOpenWrtUplinkProtocol(proto string) bool {
	switch proto {
	case "dhcp", "dhcpv6", "static", "pppoe", "pppoa", "ppp", "qmi", "mbim", "ncm", "modemmanager", "wwan":
		return true
	default:
		return false
	}
}

func firstOpenWrtPublicAddress(entries []openWrtWANAddress, ipv4 bool) string {
	for _, entry := range entries {
		ip, err := netip.ParseAddr(entry.Address)
		if err != nil || ip.Zone() != "" || ip.Is4() != ipv4 || (!ipv4 && !openWrtIPv6Global.Contains(ip)) || !ip.IsGlobalUnicast() || ip.IsPrivate() ||
			(entry.Preferred != nil && *entry.Preferred == 0) {
			continue
		}
		nonPublic := false
		for _, prefix := range openWrtNonPublicPrefixes {
			if prefix.Contains(ip) {
				nonPublic = true
				break
			}
		}
		if !nonPublic {
			return ip.String()
		}
	}
	return ""
}
