package tsubasa_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/proxy/tsubasa"
)

func allocUDPPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc udp port: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func allocTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc tcp port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startTCPEcho(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp echo listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func startUDPEcho(t *testing.T) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close() }
}

func startXrayFromJSON(t *testing.T, rawJSON string) *core.Instance {
	t.Helper()
	var cfg conf.Config
	if err := json.Unmarshal([]byte(rawJSON), &cfg); err != nil {
		t.Fatalf("decode json config: %v", err)
	}
	pbCfg, err := cfg.Build()
	if err != nil {
		t.Fatalf("build xray config: %v", err)
	}
	inst, err := core.New(pbCfg)
	if err != nil {
		t.Fatalf("core.New: %v", err)
	}
	if err := inst.Start(); err != nil {
		t.Fatalf("inst.Start: %v", err)
	}
	t.Cleanup(func() { _ = inst.Close() })
	return inst
}

func dialViaSocks5(t *testing.T, socksAddr, targetHost string, targetPort int) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", socksAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial socks: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	// Greeting: VER=5, NMETHODS=1, NOAUTH=0
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		t.Fatalf("socks greeting: %v", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil || resp[0] != 5 || resp[1] != 0 {
		t.Fatalf("socks greeting reply: %v %v", resp, err)
	}
	ip := net.ParseIP(targetHost).To4()
	req := make([]byte, 0, 10)
	req = append(req, 5, 1, 0, 1) // CONNECT IPv4
	req = append(req, ip...)
	req = binary.BigEndian.AppendUint16(req, uint16(targetPort))
	if _, err := c.Write(req); err != nil {
		t.Fatalf("socks connect: %v", err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(c, reply[:]); err != nil || reply[1] != 0 {
		t.Fatalf("socks connect reply: %v %v", reply, err)
	}
	return c
}

func TestTsubasaEndToEndTCPAndUDPWithQUICLookAndFEC(t *testing.T) {
	tcpEchoAddr, stopTCP := startTCPEcho(t)
	defer stopTCP()
	udpEchoAddr, stopUDP := startUDPEcho(t)
	defer stopUDP()

	tsubasaPort := allocUDPPort(t)
	socksPort := allocTCPPort(t)
	udpDokodemoPort := allocUDPPort(t)

	password := "tsubasa-xray-e2e-test-password-0123456789"

	// Server Xray instance: Tsubasa inbound (look=quic + FEC + HARQ) -> freedom
	serverJSON := fmt.Sprintf(`{
		"log": {"loglevel": "debug"},
		"inbounds": [{
			"tag": "tsubasa-in",
			"listen": "127.0.0.1",
			"port": %d,
			"protocol": "tsubasa",
			"settings": {
				"users": [{"email": "alice@test.local", "password": %q, "level": 0}],
				"look": "quic",
				"fec": true,
				"harq": true,
				"reorder": true
			}
		}],
		"outbounds": [{"tag": "direct", "protocol": "freedom"}]
	}`, tsubasaPort, password)
	serverInst := startXrayFromJSON(t, serverJSON)

	// Verify proxy.UserManager hot AddUser / RemoveUser on the live server inbound!
	inbHandler, err := serverInst.Inbound.GetHandler(context.Background(), "tsubasa-in")
	if err != nil {
		t.Fatalf("GetHandler: %v", err)
	}
	userMgr, ok := inbHandler.Proxy.(proxy.UserManager)
	if !ok {
		t.Fatalf("tsubasa inbound does not implement proxy.UserManager")
	}
	if got := userMgr.GetUsersCount(context.Background()); got != 1 {
		t.Fatalf("initial users count = %d, want 1", got)
	}
	bobPassword := "tsubasa-bob-hot-added-password-9876543210"
	if err := userMgr.AddUser(context.Background(), &protocol.MemoryUser{
		Email:   "bob@test.local",
		Level:   1,
		Account: &tsubasa.MemoryAccount{Password: bobPassword},
	}); err != nil {
		t.Fatalf("AddUser(bob): %v", err)
	}
	if got := userMgr.GetUsersCount(context.Background()); got != 2 {
		t.Fatalf("users count after AddUser = %d, want 2", got)
	}

	// Client Xray instance: SOCKS5 (TCP) + Dokodemo (UDP) -> Tsubasa outbound (using hot-added bob!)
	udpHost, udpPortStr, _ := net.SplitHostPort(udpEchoAddr)
	clientJSON := fmt.Sprintf(`{
		"log": {"loglevel": "debug"},
		"inbounds": [
			{
				"tag": "socks-in",
				"listen": "127.0.0.1",
				"port": %d,
				"protocol": "socks",
				"settings": {"auth": "noauth", "udp": true}
			},
			{
				"tag": "udp-in",
				"listen": "127.0.0.1",
				"port": %d,
				"protocol": "dokodemo-door",
				"settings": {"address": %q, "port": %s, "network": "udp"}
			}
		],
		"outbounds": [{
			"tag": "tsubasa-out",
			"protocol": "tsubasa",
			"settings": {
				"server": "127.0.0.1:%d",
				"password": %q,
				"look": "quic",
				"look_name": "cloudflare.com",
				"fec": true,
				"harq": true,
				"calibrate": false,
				"cc": true
			}
		}]
	}`, socksPort, udpDokodemoPort, udpHost, udpPortStr, tsubasaPort, bobPassword)
	_ = startXrayFromJSON(t, clientJSON)

	// 1. Test TCP stream through Tsubasa
	tcpHost, tcpPortStr, _ := net.SplitHostPort(tcpEchoAddr)
	var tcpPort int
	_, _ = fmt.Sscanf(tcpPortStr, "%d", &tcpPort)

	conn := dialViaSocks5(t, fmt.Sprintf("127.0.0.1:%d", socksPort), tcpHost, tcpPort)
	defer conn.Close()

	payload := bytes.Repeat([]byte("tsubasa-over-xray-tcp-stream!"), 512)
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("tcp write: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("tcp read: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("tcp echo mismatch: got %d bytes", len(got))
	}

	// 2. Test UDP datagram-on-stream through Tsubasa
	udpClient, err := net.DialTimeout("udp", fmt.Sprintf("127.0.0.1:%d", udpDokodemoPort), 5*time.Second)
	if err != nil {
		t.Fatalf("dial dokodemo udp: %v", err)
	}
	defer udpClient.Close()
	_ = udpClient.SetDeadline(time.Now().Add(5 * time.Second))

	udpMsg := []byte("tsubasa-over-xray-udp-datagram-hello-world")
	if _, err := udpClient.Write(udpMsg); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	udpBuf := make([]byte, 2048)
	n, err := udpClient.Read(udpBuf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if !bytes.Equal(udpBuf[:n], udpMsg) {
		t.Fatalf("udp echo mismatch: got %q want %q", string(udpBuf[:n]), string(udpMsg))
	}

	// 3. Test hot RemoveUser revokes bob cleanly
	if err := userMgr.RemoveUser(context.Background(), "bob@test.local"); err != nil {
		t.Fatalf("RemoveUser(bob): %v", err)
	}
	if got := userMgr.GetUsersCount(context.Background()); got != 1 {
		t.Fatalf("users count after RemoveUser = %d, want 1", got)
	}
}
