package tsubasa

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	"github.com/AFK-in-RL/tsubasa/sizing"
	"github.com/xtls/xray-core/app/routing"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	xruntime "github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport/internet/stat"
)

type inboundPacket struct {
	data []byte
	from *net.UDPAddr
}

type peerBinding struct {
	conn stat.Connection
	ctx  context.Context
}

// virtualPacketWire bridges Xray's UDP worker connections into relay.Server.
type virtualPacketWire struct {
	inCh chan inboundPacket
	done chan struct{}

	mu      sync.RWMutex
	peers   map[netip.AddrPort]*peerBinding
	local   net.Addr
	readDL  time.Time
	dlWake  chan struct{}
	closed  atomic.Bool
	closeMu sync.Once
}

func newVirtualPacketWire() *virtualPacketWire {
	return &virtualPacketWire{
		inCh:   make(chan inboundPacket, 2048),
		done:   make(chan struct{}),
		peers:  make(map[netip.AddrPort]*peerBinding),
		local:  &net.UDPAddr{IP: net.IPv4zero, Port: 0},
		dlWake: make(chan struct{}),
	}
}

func normalizeUDPAddr(addr net.Addr) (netip.AddrPort, *net.UDPAddr, bool) {
	if addr == nil {
		return netip.AddrPort{}, nil, false
	}
	switch a := addr.(type) {
	case *net.UDPAddr:
		ap := a.AddrPort()
		if !ap.IsValid() {
			return netip.AddrPort{}, nil, false
		}
		norm := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		return norm, net.UDPAddrFromAddrPort(norm), true
	default:
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return netip.AddrPort{}, nil, false
		}
		norm := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		return norm, net.UDPAddrFromAddrPort(norm), true
	}
}

func (v *virtualPacketWire) register(conn stat.Connection, ctx context.Context) (netip.AddrPort, *net.UDPAddr, *peerBinding, bool) {
	key, uaddr, ok := normalizeUDPAddr(conn.RemoteAddr())
	if !ok {
		return netip.AddrPort{}, nil, nil, false
	}
	binding := &peerBinding{conn: conn, ctx: ctx}
	v.mu.Lock()
	if la := conn.LocalAddr(); la != nil {
		if _, lua, ok := normalizeUDPAddr(la); ok {
			v.local = lua
		}
	}
	v.peers[key] = binding
	v.mu.Unlock()
	return key, uaddr, binding, true
}

func (v *virtualPacketWire) unregister(key netip.AddrPort, binding *peerBinding) {
	v.mu.Lock()
	if v.peers[key] == binding {
		delete(v.peers, key)
	}
	v.mu.Unlock()
}

func (v *virtualPacketWire) feed(data []byte, from *net.UDPAddr) {
	if v.closed.Load() || len(data) == 0 {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case v.inCh <- inboundPacket{data: cp, from: from}:
	default:
		// Shed excess datagrams under flood rather than stalling Xray's UDP worker.
	}
}

func (v *virtualPacketWire) ReadFromUDP(b []byte) (int, *net.UDPAddr, error) {
	for {
		v.mu.RLock()
		dl := v.readDL
		wake := v.dlWake
		v.mu.RUnlock()

		var timer *time.Timer
		var timeout <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, nil, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timeout = timer.C
		}

		select {
		case pkt := <-v.inCh:
			if timer != nil {
				timer.Stop()
			}
			n := copy(b, pkt.data)
			return n, pkt.from, nil
		case <-v.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-wake:
			if timer != nil {
				timer.Stop()
			}
		case <-timeout:
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (v *virtualPacketWire) WriteToUDP(b []byte, addr *net.UDPAddr) (int, error) {
	if v.closed.Load() {
		return 0, net.ErrClosed
	}
	key, _, ok := normalizeUDPAddr(addr)
	if !ok {
		return 0, net.InvalidAddrError("invalid UDP peer")
	}
	v.mu.RLock()
	binding := v.peers[key]
	v.mu.RUnlock()
	if binding == nil {
		// Peer mapping already closed/reaped; UDP drops silently.
		return len(b), nil
	}
	return binding.conn.Write(b)
}

func (v *virtualPacketWire) SetReadDeadline(t time.Time) error {
	v.mu.Lock()
	v.readDL = t
	close(v.dlWake)
	v.dlWake = make(chan struct{})
	v.mu.Unlock()
	return nil
}

func (v *virtualPacketWire) LocalAddr() net.Addr {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return v.local
}

func (v *virtualPacketWire) Close() error {
	v.closeMu.Do(func() {
		v.closed.Store(true)
		close(v.done)
	})
	return nil
}

type managedUser struct {
	email    string
	password string
	level    uint32
}

// InboundHandler implements proxy.Inbound and proxy.UserManager for Tsubasa.
type InboundHandler struct {
	config     *InboundConfig
	dispatcher routing.Dispatcher
	vwire      *virtualPacketWire
	server     *relay.Server
	usersCtrl  *relay.Users

	ctx        context.Context
	cancel     context.CancelFunc
	serverDone chan struct{}
	closeOnce  sync.Once

	tagMu      sync.RWMutex
	inboundTag string

	userMu sync.RWMutex
	users  map[string]*managedUser
}

var (
	_ proxy.Inbound     = (*InboundHandler)(nil)
	_ proxy.UserManager = (*InboundHandler)(nil)
)

func parseSizingPolicy(raw string) (sizing.Policy, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "auto":
		return sizing.Auto, nil
	case "pad", "pad-up", "padup":
		return sizing.PadUp, nil
	case "split":
		return sizing.Split, nil
	default:
		return sizing.Auto, fmt.Errorf("tsubasa: unsupported sizing policy %q", raw)
	}
}

func buildWindow(lo, hi, maxWire uint32) (sizing.Window, int) {
	wlo := int(lo)
	whi := int(hi)
	mw := int(maxWire)
	if wlo <= 0 && whi <= 0 {
		wlo = 312
		whi = 532
	}
	if mw <= 0 {
		mw = 1452
	}
	return sizing.Window{Lo: wlo, Hi: whi}, mw
}

// NewInboundHandler constructs a native Xray inbound handler speaking Tsubasa Wire v2.
func NewInboundHandler(ctx context.Context, config *InboundConfig) (*InboundHandler, error) {
	if config == nil {
		return nil, fmt.Errorf("tsubasa: inbound config is required")
	}
	if strings.TrimSpace(config.Password) == "" && len(config.Users) == 0 {
		return nil, fmt.Errorf("tsubasa: either password or users is required")
	}
	policy, err := parseSizingPolicy(config.Policy)
	if err != nil {
		return nil, err
	}
	win, maxWire := buildWindow(config.WindowLo, config.WindowHi, config.MaxWire)

	instance := xruntime.MustFromContext(ctx)
	dispatcher := instance.Dispatcher

	usersMap := make(map[string]*managedUser, len(config.Users))
	peers := make([]relay.Peer, 0, len(config.Users))
	for i, u := range config.Users {
		if u == nil {
			return nil, fmt.Errorf("tsubasa: user at index %d is nil", i)
		}
		email := strings.TrimSpace(u.Email)
		pw := strings.TrimSpace(u.Password)
		if email == "" {
			return nil, fmt.Errorf("tsubasa: user at index %d has empty email", i)
		}
		if pw == "" {
			return nil, fmt.Errorf("tsubasa: user %q has empty password", email)
		}
		key := strings.ToLower(email)
		if _, dup := usersMap[key]; dup {
			return nil, fmt.Errorf("tsubasa: duplicate user email %q", email)
		}
		usersMap[key] = &managedUser{email: email, password: pw, level: u.Level}
		peers = append(peers, relay.Peer{
			Name:        email,
			PSK:         derivePSKCached(pw),
			StreamsOnly: true,
		})
	}

	var sharedPSK []byte
	if pw := strings.TrimSpace(config.Password); pw != "" {
		sharedPSK = derivePSKCached(pw)
	}

	idle := time.Duration(config.IdleSeconds) * time.Second
	if idle <= 0 {
		idle = 120 * time.Second
	}

	usersCtrl := relay.NewUsers()
	vwire := newVirtualPacketWire()
	inCtx, inCancel := context.WithCancel(context.Background())

	h := &InboundHandler{
		config:     config,
		dispatcher: dispatcher,
		vwire:      vwire,
		usersCtrl:  usersCtrl,
		ctx:        inCtx,
		cancel:     inCancel,
		serverDone: make(chan struct{}),
		users:      usersMap,
	}

	relayCfg := relay.Config{
		PSK:          sharedPSK,
		Peers:        peers,
		Users:        usersCtrl,
		Win:          win,
		MaxWire:      maxWire,
		Policy:       policy,
		Idle:         idle,
		Streams:      true,
		Look:         strings.ToLower(strings.TrimSpace(config.Look)),
		LookTarget:   strings.TrimSpace(config.LookTarget),
		Obfs:         config.Obfs,
		ObfsPrefix:   strings.ToLower(strings.TrimSpace(config.ObfsPrefix)),
		Reorder:      config.Reorder,
		MaxRate:      config.MaxRate,
		NoTailRepair: config.NoTailRepair,
		FEC: relay.FECConfig{
			Enabled: config.Fec,
			HARQ:    config.Harq,
		},
		Dial: h.dialTarget,
	}
	if err := relayCfg.Validate(); err != nil {
		inCancel()
		_ = vwire.Close()
		return nil, fmt.Errorf("tsubasa: invalid inbound config: %w", err)
	}

	h.server = relay.NewStreamOnlyServer(vwire, relayCfg)
	go func() {
		defer close(h.serverDone)
		_ = h.server.Run(inCtx)
	}()

	return h, nil
}

func (h *InboundHandler) dialTarget(ctx context.Context, network, addr string) (net.Conn, error) {
	if network == "" {
		network = "tcp"
	}
	dest, err := xnet.ParseDestination(network + ":" + addr)
	if err != nil {
		return nil, err
	}

	// relay.Server cancels its dial ctx immediately after dialTarget returns,
	// so the dispatched Xray session must derive its lifetime from h.ctx and
	// be cancelled when the returned stream/datagram connection closes.
	streamCtx, streamCancel := context.WithCancel(h.ctx)
	inbound := &session.Inbound{
		Name: "tsubasa",
		Tag:  h.getInboundTag(),
	}
	if userName, ok := relay.DialUser(ctx); ok && userName != "" {
		var level uint32
		h.userMu.RLock()
		if mu, exists := h.users[strings.ToLower(userName)]; exists {
			level = mu.level
		}
		h.userMu.RUnlock()
		inbound.User = &protocol.MemoryUser{
			Email: userName,
			Level: level,
		}
	}
	reqCtx := session.ContextWithInbound(streamCtx, inbound)

	link, err := h.dispatcher.Dispatch(reqCtx, dest)
	if err != nil {
		streamCancel()
		return nil, err
	}

	if network == "udp" {
		return newDatagramLinkConn(link.Reader, link.Writer, packetAddress(addr), &dest, streamCancel), nil
	}
	return newStreamLinkConn(link.Reader, link.Writer, packetAddress(addr), streamCancel), nil
}

func (h *InboundHandler) getInboundTag() string {
	h.tagMu.RLock()
	defer h.tagMu.RUnlock()
	return h.inboundTag
}

func (h *InboundHandler) captureInboundTag(ctx context.Context) {
	inb := session.InboundFromContext(ctx)
	if inb == nil || inb.Tag == "" {
		return
	}
	h.tagMu.RLock()
	already := h.inboundTag != ""
	h.tagMu.RUnlock()
	if already {
		return
	}
	h.tagMu.Lock()
	if h.inboundTag == "" {
		h.inboundTag = inb.Tag
	}
	h.tagMu.Unlock()
}

// Network implements proxy.Inbound.
func (h *InboundHandler) Network() []xnet.Network {
	return []xnet.Network{xnet.Network_UDP}
}

// UDPPacketBufferSize requests 65535-byte buffers from Xray's UDP worker.
func (h *InboundHandler) UDPPacketBufferSize() int32 { return 65535 }

// Process implements proxy.Inbound.
func (h *InboundHandler) Process(ctx context.Context, network xnet.Network, conn stat.Connection, dispatcher routing.Dispatcher) error {
	if network != xnet.Network_UDP {
		return nil
	}
	h.captureInboundTag(ctx)

	defer conn.Close()
	stopCaller := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCaller()
	stopHandler := context.AfterFunc(h.ctx, func() { _ = conn.Close() })
	defer stopHandler()

	key, uaddr, binding, ok := h.vwire.register(conn, ctx)
	if !ok {
		return fmt.Errorf("tsubasa: invalid remote UDP address %v", conn.RemoteAddr())
	}
	defer h.vwire.unregister(key, binding)

	reader := newFullPacketReader(conn)
	for {
		packets, readErr := reader.ReadMultiBuffer()
		for _, pkt := range packets {
			if pkt != nil && !pkt.IsEmpty() {
				h.vwire.feed(pkt.Bytes(), uaddr)
			}
		}
		buf.ReleaseMulti(packets)
		if readErr != nil {
			if isClosedErr(readErr) || ctx.Err() != nil || h.ctx.Err() != nil {
				return nil
			}
			return readErr
		}
	}
}

// Close implements common.Closable.
func (h *InboundHandler) Close() error {
	h.closeOnce.Do(func() {
		h.cancel()
		_ = h.vwire.Close()
		<-h.serverDone
	})
	return nil
}

// ---- proxy.UserManager implementation (hot multi-user reload) ----

func (h *InboundHandler) rebuildPeersLocked() []relay.Peer {
	peers := make([]relay.Peer, 0, len(h.users))
	for _, u := range h.users {
		peers = append(peers, relay.Peer{
			Name:        u.email,
			PSK:         derivePSKCached(u.password),
			StreamsOnly: true,
		})
	}
	sort.Slice(peers, func(i, j int) bool { return peers[i].Name < peers[j].Name })
	return peers
}

func (h *InboundHandler) AddUser(_ context.Context, user *protocol.MemoryUser) error {
	if user == nil || strings.TrimSpace(user.Email) == "" {
		return fmt.Errorf("tsubasa: user email is required")
	}
	acc, ok := user.Account.(*MemoryAccount)
	if !ok || acc == nil || strings.TrimSpace(acc.Password) == "" {
		return fmt.Errorf("tsubasa: invalid user account")
	}
	email := strings.TrimSpace(user.Email)
	key := strings.ToLower(email)

	h.userMu.Lock()
	defer h.userMu.Unlock()
	prev, hadPrev := h.users[key]
	h.users[key] = &managedUser{email: email, password: acc.Password, level: user.Level}
	if _, err := h.usersCtrl.Reload(h.rebuildPeersLocked()); err != nil {
		if hadPrev {
			h.users[key] = prev
		} else {
			delete(h.users, key)
		}
		return err
	}
	return nil
}

func (h *InboundHandler) RemoveUser(_ context.Context, email string) error {
	key := strings.ToLower(strings.TrimSpace(email))
	if key == "" {
		return fmt.Errorf("tsubasa: user email is required")
	}
	h.userMu.Lock()
	defer h.userMu.Unlock()
	prev, exists := h.users[key]
	if !exists {
		return fmt.Errorf("tsubasa: user %q not found", email)
	}
	delete(h.users, key)
	if _, err := h.usersCtrl.Reload(h.rebuildPeersLocked()); err != nil {
		h.users[key] = prev
		return err
	}
	return nil
}

func (h *InboundHandler) GetUser(_ context.Context, email string) *protocol.MemoryUser {
	key := strings.ToLower(strings.TrimSpace(email))
	h.userMu.RLock()
	u := h.users[key]
	h.userMu.RUnlock()
	if u == nil {
		return nil
	}
	return &protocol.MemoryUser{
		Email:   u.email,
		Level:   u.level,
		Account: &MemoryAccount{Password: u.password},
	}
}

func (h *InboundHandler) GetUsers(_ context.Context) []*protocol.MemoryUser {
	h.userMu.RLock()
	out := make([]*protocol.MemoryUser, 0, len(h.users))
	for _, u := range h.users {
		out = append(out, &protocol.MemoryUser{
			Email:   u.email,
			Level:   u.level,
			Account: &MemoryAccount{Password: u.password},
		})
	}
	h.userMu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Email < out[j].Email })
	return out
}

func (h *InboundHandler) GetUsersCount(_ context.Context) int64 {
	h.userMu.RLock()
	defer h.userMu.RUnlock()
	return int64(len(h.users))
}

// UserStats exposes live Tsubasa per-user byte & session metrics.
func (h *InboundHandler) UserStats() []relay.UserStat {
	if h.usersCtrl == nil {
		return nil
	}
	return h.usersCtrl.Users()
}
