// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"context"
	"io"
	"sync"
	"time"
)

// PacketWire is the datagram transport surface a Server reads from and writes to.
// Exported for embedded integrations (such as Xray-core's proxy/tsubasa) that
// multiplex incoming UDP packets from their own listener into a Tsubasa Server.
type PacketWire = packetWire

type noopUpstream struct {
	ctx       context.Context
	closed    chan struct{}
	closeOnce sync.Once
}

func newNoopUpstream(ctx context.Context) *noopUpstream {
	return &noopUpstream{ctx: ctx, closed: make(chan struct{})}
}

func (n *noopUpstream) WriteApp([]byte) error { return nil }

func (n *noopUpstream) ReadApp() ([]byte, error) {
	t := time.NewTimer(250 * time.Millisecond)
	defer t.Stop()
	select {
	case <-n.closed:
		return nil, io.EOF
	case <-n.ctx.Done():
		return nil, io.EOF
	case <-t.C:
		return nil, errUpTimeout
	}
}

func (n *noopUpstream) Close() error {
	n.closeOnce.Do(func() { close(n.closed) })
	return nil
}

// NewStreamOnlyServer constructs a Tsubasa Server dedicated to carrying
// reliable streams and datagrams-on-streams (no TUN device or fixed UDP
// upstream). Incoming TCP and UDP streams are dialed through cfg.Dial.
func NewStreamOnlyServer(conn PacketWire, cfg Config) *Server {
	cfg.Streams = true
	s := NewServer(conn, nil, cfg)
	s.newUpstream = func(ctx context.Context, _ uint32) (upConn, error) {
		return newNoopUpstream(ctx), nil
	}
	return s
}

// LookupUserKey returns the raw 32-byte PSK derived from a password string,
// kept here as a convenience alias if callers import only relay.
func (s *Server) StreamUsers() *Users {
	return s.cfg.Users
}
