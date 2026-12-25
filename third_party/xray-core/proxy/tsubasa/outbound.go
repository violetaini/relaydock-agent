package tsubasa

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AFK-in-RL/tsubasa/relay"
	dnstypes "github.com/xtls/xray-core/app/dns/types"
	"github.com/xtls/xray-core/app/policy"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	xruntime "github.com/xtls/xray-core/core/runtime"
	"github.com/xtls/xray-core/proxy"
)

type noopPacketIO struct {
	closed    chan struct{}
	wake      chan struct{}
	closeOnce sync.Once
}

func newNoopPacketIO() *noopPacketIO {
	return &noopPacketIO{
		closed: make(chan struct{}),
		wake:   make(chan struct{}, 1),
	}
}

func (n *noopPacketIO) ReadPacket() ([]byte, error) {
	t := time.NewTimer(250 * time.Millisecond)
	defer t.Stop()
	select {
	case <-n.closed:
		return nil, net.ErrClosed
	case <-n.wake:
		return nil, relay.ErrNoPacket
	case <-t.C:
		return nil, relay.ErrNoPacket
	}
}

func (n *noopPacketIO) WakeRead() {
	select {
	case n.wake <- struct{}{}:
	default:
	}
}

func (n *noopPacketIO) WritePacket([]byte) error { return nil }

func (n *noopPacketIO) Close() error {
	n.closeOnce.Do(func() { close(n.closed) })
	return nil
}

// OutboundHandler implements proxy.Outbound for Tsubasa Wire v2 streams & datagrams.
type OutboundHandler struct {
	config   *OutboundConfig
	policy   *policy.Instance
	resolver dnstypes.Client

	baseCfg relay.Config
	targets []string

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once

	clientMu sync.Mutex
	client   *relay.Client
	app      *noopPacketIO
	readyCh  chan struct{}
}

var _ proxy.Outbound = (*OutboundHandler)(nil)

// NewOutboundHandler constructs a native Xray outbound handler speaking Tsubasa Wire v2.
func NewOutboundHandler(ctx context.Context, config *OutboundConfig) (*OutboundHandler, error) {
	if config == nil {
		return nil, fmt.Errorf("tsubasa: outbound config is required")
	}
	if strings.TrimSpace(config.Password) == "" {
		return nil, fmt.Errorf("tsubasa: outbound password is required")
	}

	var targets []string
	if s := strings.TrimSpace(config.Server); s != "" {
		targets = append(targets, s)
	}
	for _, s := range config.Servers {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			targets = append(targets, trimmed)
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("tsubasa: outbound server is required")
	}

	policyVal, err := parseSizingPolicy(config.Policy)
	if err != nil {
		return nil, err
	}
	win, maxWire := buildWindow(config.WindowLo, config.WindowHi, config.MaxWire)

	paths := int(config.Paths)
	if paths <= 0 {
		paths = 1
	}

	relayCfg := relay.Config{
		PSK:          derivePSKCached(strings.TrimSpace(config.Password)),
		Win:          win,
		MaxWire:      maxWire,
		Policy:       policyVal,
		Calibrate:    config.Calibrate,
		Measure:      true,
		CC:           config.Cc,
		Look:         strings.ToLower(strings.TrimSpace(config.Look)),
		LookName:     strings.TrimSpace(config.LookName),
		Obfs:         config.Obfs,
		ObfsPrefix:   strings.ToLower(strings.TrimSpace(config.ObfsPrefix)),
		Reorder:      config.Reorder,
		Paths:        paths,
		Hop:          time.Duration(config.HopSeconds) * time.Second,
		MaxRate:      config.MaxRate,
		NoTailRepair: config.NoTailRepair,
		FEC: relay.FECConfig{
			Enabled: config.Fec,
			HARQ:    config.Harq,
		},
	}
	if err := relayCfg.Validate(); err != nil {
		return nil, fmt.Errorf("tsubasa: invalid outbound config: %w", err)
	}

	instance := xruntime.MustFromContext(ctx)
	outCtx, outCancel := context.WithCancel(context.Background())

	return &OutboundHandler{
		config:   config,
		policy:   instance.Policy,
		resolver: instance.DNS,
		baseCfg:  relayCfg,
		targets:  targets,
		ctx:      outCtx,
		cancel:   outCancel,
	}, nil
}

func (h *OutboundHandler) resolveTargets(ctx context.Context) ([]*net.UDPAddr, error) {
	var addrs []*net.UDPAddr
	for _, raw := range h.targets {
		host, portSpec, err := net.SplitHostPort(raw)
		if err != nil {
			return nil, fmt.Errorf("tsubasa: invalid server %q: %w", raw, err)
		}
		ports, err := parsePortSpec(portSpec)
		if err != nil {
			return nil, fmt.Errorf("tsubasa: invalid server port %q: %w", raw, err)
		}
		ip, err := h.resolveHost(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("tsubasa: resolve %q: %w", host, err)
		}
		for _, p := range ports {
			addrs = append(addrs, &net.UDPAddr{IP: ip, Port: p})
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("tsubasa: no server addresses resolved")
	}
	return addrs, nil
}

func parsePortSpec(spec string) ([]int, error) {
	if firstStr, lastStr, ok := strings.Cut(spec, "-"); ok {
		first, err := strconv.Atoi(strings.TrimSpace(firstStr))
		if err != nil || first < 1 || first > 65535 {
			return nil, fmt.Errorf("invalid range start %q", firstStr)
		}
		last, err := strconv.Atoi(strings.TrimSpace(lastStr))
		if err != nil || last < first || last > 65535 {
			return nil, fmt.Errorf("invalid range end %q", lastStr)
		}
		if last-first > 64 {
			last = first + 64
		}
		out := make([]int, 0, last-first+1)
		for p := first; p <= last; p++ {
			out = append(out, p)
		}
		return out, nil
	}
	p, err := strconv.Atoi(strings.TrimSpace(spec))
	if err != nil || p < 1 || p > 65535 {
		return nil, fmt.Errorf("invalid port %q", spec)
	}
	return []int{p}, nil
}

func (h *OutboundHandler) resolveHost(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	if h.resolver != nil {
		ips, _, err := h.resolver.LookupIP(ctx, host, dnstypes.IPOption{IPv4Enable: true, IPv6Enable: true})
		if err == nil && len(ips) > 0 {
			return ips[0], nil
		}
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no IP addresses found for %q", host)
	}
	return ips[0].IP, nil
}

func (h *OutboundHandler) ensureClient(ctx context.Context) (*relay.Client, error) {
	h.clientMu.Lock()
	if h.client != nil {
		cli := h.client
		h.clientMu.Unlock()
		return cli, nil
	}

	if err := h.ctx.Err(); err != nil {
		h.clientMu.Unlock()
		return nil, err
	}

	addrs, err := h.resolveTargets(ctx)
	if err != nil {
		h.clientMu.Unlock()
		return nil, err
	}

	cfg := h.baseCfg
	readyCh := make(chan struct{})
	var readyOnce sync.Once
	cfg.OnSession = func(_ string, streams bool) {
		if streams {
			readyOnce.Do(func() { close(readyCh) })
		}
	}

	app := newNoopPacketIO()
	cli := relay.NewPacketClient(app, addrs, cfg, 25*time.Second)

	// Start completes the initial handshake (Wait up to ctx deadline or 10s).
	startCtx := h.ctx
	startDone := make(chan error, 1)
	go func() {
		startDone <- cli.Start(startCtx)
	}()

	waitCtx, waitCancel := context.WithTimeout(ctx, 10*time.Second)
	defer waitCancel()

	select {
	case err := <-startDone:
		if err != nil {
			_ = app.Close()
			h.clientMu.Unlock()
			return nil, fmt.Errorf("tsubasa: handshake failed: %w", err)
		}
	case <-waitCtx.Done():
		_ = app.Close()
		h.clientMu.Unlock()
		return nil, fmt.Errorf("tsubasa: handshake timed out: %w", waitCtx.Err())
	case <-h.ctx.Done():
		_ = app.Close()
		h.clientMu.Unlock()
		return nil, h.ctx.Err()
	}

	h.client = cli
	h.app = app
	h.readyCh = readyCh
	h.clientMu.Unlock()
	return cli, nil
}

// Process implements proxy.Outbound.
func (h *OutboundHandler) Process(ctx context.Context, link *buf.Link) error {
	outbounds := session.OutboundsFromContext(ctx)
	if len(outbounds) == 0 || !outbounds[len(outbounds)-1].Target.IsValid() {
		return fmt.Errorf("tsubasa: target not found in context")
	}
	destination := outbounds[len(outbounds)-1].Target
	targetAddr := destination.NetAddr()

	cli, err := h.ensureClient(ctx)
	if err != nil {
		return err
	}

	idle := 300 * time.Second
	if h.policy != nil && h.policy.ForLevel(0).Timeouts.ConnectionIdle > 0 {
		idle = h.policy.ForLevel(0).Timeouts.ConnectionIdle
	}

	if destination.Network == xnet.Network_UDP {
		return h.processUDP(ctx, cli, link, destination, targetAddr, idle)
	}
	return h.processTCP(ctx, cli, link, targetAddr, idle)
}

type activityChan chan struct{}

func (a activityChan) Update() {
	select {
	case a <- struct{}{}:
	default:
	}
}

func (h *OutboundHandler) processTCP(ctx context.Context, cli *relay.Client, link *buf.Link, targetAddr string, idle time.Duration) error {
	stream, err := cli.OpenStream(targetAddr)
	if err != nil {
		return fmt.Errorf("tsubasa: open stream %s: %w", targetAddr, err)
	}
	defer stream.Close()

	abort := func() {
		_ = stream.Close()
		_ = common.Interrupt(link.Reader)
		_ = common.Interrupt(link.Writer)
	}
	stopCaller := context.AfterFunc(ctx, abort)
	defer stopCaller()
	stopHandler := context.AfterFunc(h.ctx, abort)
	defer stopHandler()
	defer abort()

	activity := make(activityChan, 1)

	uploadDone := make(chan error, 1)
	go func() {
		err := buf.Copy(link.Reader, buf.NewWriter(stream), buf.UpdateActivity(activity))
		if err == nil {
			if cw, ok := stream.(interface{ CloseWrite() error }); ok {
				err = cw.CloseWrite()
			}
		}
		uploadDone <- err
	}()

	downloadDone := make(chan error, 1)
	go func() {
		err := buf.Copy(buf.NewReader(stream), link.Writer, buf.UpdateActivity(activity))
		if err == nil {
			_ = common.Close(link.Writer)
		}
		downloadDone <- err
	}()

	timer := time.NewTimer(idle)
	defer timer.Stop()

	var result error
	for uploadDone != nil || downloadDone != nil {
		select {
		case <-ctx.Done():
			result = ctx.Err()
			abort()
			return result
		case <-h.ctx.Done():
			result = h.ctx.Err()
			abort()
			return result
		case <-timer.C:
			abort()
			return fmt.Errorf("tsubasa: idle timeout")
		case <-activity:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(idle)
		case err := <-uploadDone:
			uploadDone = nil
			if err != nil && !isClosedErr(err) && result == nil {
				result = err
			}
		case err := <-downloadDone:
			downloadDone = nil
			if err != nil && !isClosedErr(err) && result == nil {
				result = err
			}
		}
	}
	return result
}

func (h *OutboundHandler) processUDP(ctx context.Context, cli *relay.Client, link *buf.Link, dest xnet.Destination, targetAddr string, idle time.Duration) error {
	flow, err := cli.OpenUDP(targetAddr)
	if err != nil {
		return fmt.Errorf("tsubasa: open udp %s: %w", targetAddr, err)
	}
	defer flow.Close()

	abort := func() {
		_ = flow.Close()
		_ = common.Interrupt(link.Reader)
		_ = common.Interrupt(link.Writer)
	}
	stopCaller := context.AfterFunc(ctx, abort)
	defer stopCaller()
	stopHandler := context.AfterFunc(h.ctx, abort)
	defer stopHandler()
	defer abort()

	activity := make(activityChan, 1)

	uploadDone := make(chan error, 1)
	go func() {
		for {
			mb, err := link.Reader.ReadMultiBuffer()
			for _, b := range mb {
				if b == nil || b.IsEmpty() {
					continue
				}
				activity.Update()
				if serr := flow.SendDatagram(b.Bytes()); serr != nil && !errors.Is(serr, relay.ErrDatagramTooLarge) {
					buf.ReleaseMulti(mb)
					uploadDone <- serr
					return
				}
			}
			buf.ReleaseMulti(mb)
			if err != nil {
				uploadDone <- err
				return
			}
		}
	}()

	downloadDone := make(chan error, 1)
	go func() {
		for {
			_ = flow.SetReadDeadline(time.Now().Add(min(idle, 15*time.Second)))
			payload, err := flow.ReadDatagram()
			if err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					if ctx.Err() == nil && h.ctx.Err() == nil {
						continue
					}
				}
				downloadDone <- err
				return
			}
			activity.Update()
			b := ownedDatagram(payload)
			d := dest
			b.UDP = &d
			if werr := link.Writer.WriteMultiBuffer(buf.MultiBuffer{b}); werr != nil {
				downloadDone <- werr
				return
			}
		}
	}()

	timer := time.NewTimer(idle)
	defer timer.Stop()

	for uploadDone != nil || downloadDone != nil {
		select {
		case <-ctx.Done():
			abort()
			return ctx.Err()
		case <-h.ctx.Done():
			abort()
			return h.ctx.Err()
		case <-timer.C:
			abort()
			return nil
		case <-activity:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(idle)
		case err := <-uploadDone:
			uploadDone = nil
			if err != nil && !isClosedErr(err) {
				abort()
				return err
			}
		case err := <-downloadDone:
			downloadDone = nil
			if err != nil && !isClosedErr(err) {
				abort()
				return err
			}
		}
	}
	return nil
}

// Stats returns live Tsubasa client statistics if started.
func (h *OutboundHandler) Stats() (relay.Stats, bool) {
	h.clientMu.Lock()
	cli := h.client
	h.clientMu.Unlock()
	if cli == nil {
		return relay.Stats{}, false
	}
	return cli.Stats(), true
}

// Close implements common.Closable.
func (h *OutboundHandler) Close() error {
	h.closeOnce.Do(func() {
		h.cancel()
		h.clientMu.Lock()
		app := h.app
		h.clientMu.Unlock()
		if app != nil {
			_ = app.Close()
		}
	})
	return nil
}
