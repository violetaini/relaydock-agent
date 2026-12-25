package inbound

import (
	"bytes"
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	udp "github.com/xtls/xray-core/common/protocol/udp"
)

func TestChitandaUDPListenerAllocationBudgetAndRelease(t *testing.T) {
	baseline := atomic.LoadInt64(&globalUDPQueueBytes)
	l := &udpListener{budgeted: true}
	b := buf.NewWithSize(1200)
	b.Extend(1200)
	cost := udpPacketBudgetCost(1200)
	if !l.reserveQueueBytes(cost) {
		t.Fatal("valid reservation rejected")
	}
	if queued, _ := l.queueStats(); queued != cost {
		t.Fatalf("reserved %d, want %d", queued, cost)
	}
	l.releaseQueuedPacket(&udp.Packet{Payload: b})
	b.Release()
	if queued, _ := l.queueStats(); queued != 0 || atomic.LoadInt64(&globalUDPQueueBytes) != baseline {
		t.Fatal("reservation leak")
	}
	if l.reserveQueueBytes(16<<20 + 1) {
		t.Fatal("per-listener limit exceeded")
	}
}

func TestChitandaOptInUDPListenerKeepsLargePackets(t *testing.T) {
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &udpListener{
		ctx:        ctx,
		cancel:     cancel,
		conn:       pc,
		udpConn:    pc,
		packetSize: 65535,
		budgeted:   true,
		cache:      make(chan *udp.Packet, 8),
		local:      xnet.DestinationFromAddr(pc.LocalAddr()),
		activeConn: make(map[xnet.Destination]*udpSessionConn),
		done:       make(chan struct{}),
	}
	go l.readLoop()
	defer func() {
		cancel()
		_ = pc.Close()
		for packet := range l.cache {
			l.releaseQueuedPacket(packet)
			packet.Payload.Release()
		}
	}()

	sender, err := net.DialUDP("udp", nil, pc.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	payload := bytes.Repeat([]byte{19}, 9000)
	if _, err := sender.Write(payload); err != nil {
		t.Fatal(err)
	}
	select {
	case packet := <-l.cache:
		l.releaseQueuedPacket(packet)
		defer packet.Payload.Release()
		if !bytes.Equal(packet.Payload.Bytes(), payload) {
			t.Fatalf("UDP listener truncated 9000 bytes to %d", packet.Payload.Len())
		}
	case <-time.After(time.Second):
		t.Fatal("large datagram not delivered")
	}
}
