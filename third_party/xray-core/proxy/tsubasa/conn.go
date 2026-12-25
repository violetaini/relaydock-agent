package tsubasa

import (
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
)

type packetAddress string

func (packetAddress) Network() string  { return "udp" }
func (a packetAddress) String() string { return string(a) }

func ownedDatagram(p []byte) *buf.Buffer {
	b := buf.NewWithSize(int32(max(1, len(p))))
	copy(b.Extend(int32(len(p))), p)
	return b
}

// fullPacketReader reads up to 65535-byte UDP datagrams without truncating
// them to Xray's default 2048-byte buffer size.
type fullPacketReader struct {
	r   io.Reader
	buf [65535]byte
}

func newFullPacketReader(r io.Reader) buf.Reader {
	if br, ok := r.(buf.Reader); ok {
		return br
	}
	return &fullPacketReader{r: r}
}

func (r *fullPacketReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	n, err := r.r.Read(r.buf[:])
	if err != nil && n == 0 {
		return nil, err
	}
	return buf.MultiBuffer{ownedDatagram(r.buf[:n])}, err
}

// streamLinkConn adapts an Xray buf.Link into a net.Conn for TCP streams.
type streamLinkConn struct {
	reader  *buf.BufferedReader
	writer  buf.Writer
	remote  net.Addr
	onClose func()

	closeOnce sync.Once
}

func newStreamLinkConn(r buf.Reader, w buf.Writer, remote net.Addr, onClose func()) *streamLinkConn {
	return &streamLinkConn{
		reader:  &buf.BufferedReader{Reader: r},
		writer:  w,
		remote:  remote,
		onClose: onClose,
	}
}

func (c *streamLinkConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *streamLinkConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	remaining := p
	for len(remaining) > 0 {
		chunk := remaining
		if len(chunk) > buf.Size {
			chunk = remaining[:buf.Size]
		}
		b := buf.New()
		_, _ = b.Write(chunk)
		if err := c.writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
			b.Release()
			return len(p) - len(remaining), err
		}
		remaining = remaining[len(chunk):]
	}
	return len(p), nil
}

func (c *streamLinkConn) CloseWrite() error {
	return common.Close(c.writer)
}

func (c *streamLinkConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		if c.onClose != nil {
			c.onClose()
		}
		_ = common.Interrupt(c.reader.Reader)
		_ = common.Close(c.reader)
		err = common.Close(c.writer)
	})
	return err
}

func (c *streamLinkConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4zero} }
func (c *streamLinkConn) RemoteAddr() net.Addr               { return c.remote }
func (c *streamLinkConn) SetDeadline(time.Time) error        { return nil }
func (c *streamLinkConn) SetReadDeadline(time.Time) error    { return nil }
func (c *streamLinkConn) SetWriteDeadline(time.Time) error   { return nil }

// datagramLinkConn adapts an Xray buf.Link into a deadline-aware datagram
// net.Conn (preserving one buf.Buffer per UDP packet) for Tsubasa's serveUDP.
type datagramLinkConn struct {
	reader  buf.Reader
	writer  buf.Writer
	remote  net.Addr
	dest    *xnet.Destination
	onClose func()

	packets chan *buf.Buffer
	done    chan struct{}
	errMu   sync.Mutex
	readErr error

	dlMu      sync.Mutex
	readDL    time.Time
	dlChanged chan struct{}

	closeOnce sync.Once
}

func newDatagramLinkConn(r buf.Reader, w buf.Writer, remote net.Addr, dest *xnet.Destination, onClose func()) *datagramLinkConn {
	c := &datagramLinkConn{
		reader:    r,
		writer:    w,
		remote:    remote,
		dest:      dest,
		onClose:   onClose,
		packets:   make(chan *buf.Buffer, 64),
		done:      make(chan struct{}),
		dlChanged: make(chan struct{}),
	}
	go c.readLoop()
	return c
}

func (c *datagramLinkConn) readLoop() {
	defer close(c.packets)
	for {
		mb, err := c.reader.ReadMultiBuffer()
		for i, b := range mb {
			mb[i] = nil
			if b == nil {
				continue
			}
			select {
			case c.packets <- b:
			case <-c.done:
				b.Release()
				for j := i + 1; j < len(mb); j++ {
					if mb[j] != nil {
						mb[j].Release()
					}
				}
				return
			}
		}
		if err != nil {
			c.errMu.Lock()
			c.readErr = err
			c.errMu.Unlock()
			return
		}
	}
}

func (c *datagramLinkConn) Read(p []byte) (int, error) {
	for {
		c.dlMu.Lock()
		dl := c.readDL
		ch := c.dlChanged
		c.dlMu.Unlock()

		var timer *time.Timer
		var timeout <-chan time.Time
		if !dl.IsZero() {
			wait := time.Until(dl)
			if wait <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(wait)
			timeout = timer.C
		}

		select {
		case b, ok := <-c.packets:
			if timer != nil {
				timer.Stop()
			}
			if !ok {
				c.errMu.Lock()
				err := c.readErr
				c.errMu.Unlock()
				if err == nil {
					err = io.EOF
				}
				return 0, err
			}
			n := copy(p, b.Bytes())
			b.Release()
			return n, nil
		case <-c.done:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case <-ch:
			if timer != nil {
				timer.Stop()
			}
		case <-timeout:
			return 0, os.ErrDeadlineExceeded
		}
	}
}

func (c *datagramLinkConn) Write(p []byte) (int, error) {
	if len(p) > 65535 {
		return 0, io.ErrShortBuffer
	}
	b := ownedDatagram(p)
	if c.dest != nil {
		d := *c.dest
		b.UDP = &d
	}
	if err := c.writer.WriteMultiBuffer(buf.MultiBuffer{b}); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *datagramLinkConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.done)
		if c.onClose != nil {
			c.onClose()
		}
		_ = common.Interrupt(c.reader)
		_ = common.Close(c.reader)
		err = common.Close(c.writer)
	})
	return err
}

func (c *datagramLinkConn) LocalAddr() net.Addr  { return &net.UDPAddr{IP: net.IPv4zero} }
func (c *datagramLinkConn) RemoteAddr() net.Addr { return c.remote }

func (c *datagramLinkConn) SetReadDeadline(t time.Time) error {
	c.dlMu.Lock()
	c.readDL = t
	close(c.dlChanged)
	c.dlChanged = make(chan struct{})
	c.dlMu.Unlock()
	return nil
}

func (c *datagramLinkConn) SetWriteDeadline(time.Time) error { return nil }
func (c *datagramLinkConn) SetDeadline(t time.Time) error    { return c.SetReadDeadline(t) }

func isClosedErr(err error) bool {
	return err == nil || errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed)
}
