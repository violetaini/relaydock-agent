package agent

import (
	"os"
	"testing"

	"github.com/violetaini/relaydock-agent/internal/util"
)

func TestOpenWrtWANAddressSelection(t *testing.T) {
	data := []byte(`{"interface":[
		{"interface":"vpn","proto":"wireguard","up":true,"route":[{"target":"0.0.0.0","mask":0}],"ipv4-address":[{"address":"8.8.8.8"}]},
		{"interface":"wan","proto":"pppoe","up":true,"ipv4-address":[{"address":"100.64.2.3"},{"address":"223.5.5.10"}],"ipv6-address":[{"address":"fe80::1"}]},
		{"interface":"wan6","proto":"dhcpv6","up":false,"ipv6-address":[{"address":"2408::2"}]},
		{"interface":"wan_6","proto":"dhcpv6","up":true,"ipv6-address":[{"address":"fd12::1"},{"address":"2408::3","preferred":0},{"address":"2408::4","preferred":3600}]}
	]}`)
	if ipv4, ipv6 := parseOpenWrtWANAddresses(data); ipv4 != "223.5.5.10" || ipv6 != "2408::4" {
		t.Fatalf("unexpected WAN addresses %q, %q", ipv4, ipv6)
	}
	data = []byte(`{"interface":[{"interface":"wan","proto":"dhcp","up":true,"ipv4-address":[{"address":"192.168.0.2"}],"ipv6-address":[{"address":"::ffff:223.5.5.10"}]}]}`)
	if ipv4, ipv6 := parseOpenWrtWANAddresses(data); ipv4 != "" || ipv6 != "" {
		t.Fatalf("non-public or wrong-family addresses selected: %q, %q", ipv4, ipv6)
	}
}

func TestOpenWrtWANChoosesMainDefaultRoutesByFamily(t *testing.T) {
	data := []byte(`{"interface":[
		{"interface":"backup","proto":"dhcp","up":true,"metric":30,"ipv4-address":[{"address":"223.5.5.11"}],"route":[{"target":"0.0.0.0","mask":0}]},
		{"interface":"wan","proto":"dhcp","up":true,"metric":10,"ipv4-address":[{"address":"223.5.5.12"}],"route":[{"target":"0.0.0.0","mask":0,"metric":40}]},
		{"interface":"uplink","proto":"pppoe","up":true,"metric":20,"ipv4-address":[{"address":"223.5.5.13"}],"route":[{"target":"0.0.0.0","mask":0,"table":254}]},
		{"interface":"policy","proto":"static","up":true,"ipv4-address":[{"address":"223.5.5.14"}],"route":[{"target":"0.0.0.0","mask":0,"table":100}]},
		{"interface":"northbound6","proto":"dhcpv6","up":true,"ipv6-address":[{"address":"2408::5"}],"route":[{"target":"::","mask":0,"metric":512}]},
		{"interface":"tunnel","proto":"wireguard","up":true,"ipv6-address":[{"address":"2408::6"}],"route":[{"target":"::","mask":0}]}
	]}`)
	if ipv4, ipv6 := parseOpenWrtWANAddresses(data); ipv4 != "223.5.5.13" || ipv6 != "2408::5" {
		t.Fatalf("unexpected WAN addresses %q, %q", ipv4, ipv6)
	}
}

func TestOpenWrtWANNATUsesFallback(t *testing.T) {
	data := []byte(`{"interface":[
		{"interface":"wan","proto":"dhcp","up":true,"ipv4-address":[{"address":"100.64.2.3"}],"route":[{"target":"0.0.0.0","mask":0}]},
		{"interface":"failover","proto":"dhcp","up":true,"ipv4-address":[{"address":"223.5.5.13"}],"route":[{"target":"0.0.0.0","mask":0,"metric":30}]},
		{"interface":"lan","proto":"static","up":true,"ipv6-address":[{"address":"2408::10"}]}
	]}`)
	if ipv4, ipv6 := parseOpenWrtWANAddresses(data); ipv4 != "" || ipv6 != "" {
		t.Fatalf("unexpected addresses behind NAT: %q, %q", ipv4, ipv6)
	}
}

func TestOpenWrtWANIPv6AddressUsesSameDeviceAlias(t *testing.T) {
	data := []byte(`{"interface":[
		{"interface":"fiber","l3_device":"pppoe-fiber","proto":"pppoe","up":true,"route":[{"target":"::","mask":0}],"ipv6-address":[{"address":"fe80::1"}]},
		{"interface":"backup6","l3_device":"eth3","proto":"dhcpv6","up":true,"ipv6-address":[{"address":"2408::8"}]},
		{"interface":"fiber_6","l3_device":"pppoe-fiber","proto":"dhcpv6","up":true,"ipv6-address":[{"address":"2408::9"}]}
	]}`)
	if ipv4, ipv6 := parseOpenWrtWANAddresses(data); ipv4 != "" || ipv6 != "2408::9" {
		t.Fatalf("unexpected addresses for split PPPoE IPv6: %q, %q", ipv4, ipv6)
	}
}

func TestOpenWrtWANIPv6OnlyAndMalformedInput(t *testing.T) {
	data := []byte(`{"interface":[
		{"interface":"wan6","proto":"dhcpv6","up":true,"route":[{"target":"::","mask":0}],"ipv6-address":[{"address":"3fff::1"},{"address":"fe80::1%eth0"},{"address":"2408::7"}]}
	]}`)
	if ipv4, ipv6 := parseOpenWrtWANAddresses(data); ipv4 != "" || ipv6 != "2408::7" {
		t.Fatalf("unexpected IPv6-only addresses: %q, %q", ipv4, ipv6)
	}
	if ipv4, ipv6 := parseOpenWrtWANAddresses([]byte(`{"interface":`)); ipv4 != "" || ipv6 != "" {
		t.Fatalf("malformed response reported %q, %q", ipv4, ipv6)
	}
}

func TestOpenWrtWANNetifdOnDevice(t *testing.T) {
	want4, want6 := os.Getenv("RELAYDOCK_TEST_WAN_IPV4"), os.Getenv("RELAYDOCK_TEST_WAN_IPV6")
	if want4 == "" && want6 == "" {
		t.Skip("requires expected WAN addresses on an OpenWrt test device")
	}
	util.EnablePortableAgent()
	if ipv4, ipv6 := readOpenWrtWANAddresses(t.Context()); ipv4 != want4 || ipv6 != want6 {
		t.Fatalf("netifd returned %q/%q, want %q/%q", ipv4, ipv6, want4, want6)
	}
}
