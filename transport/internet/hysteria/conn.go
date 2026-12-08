package hysteria

import (
	"context"
	"encoding/binary"
	stderrors "errors"
	"io"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/quicvarint"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/transport/internet"
)

type zeroRttAuthState struct {
	qconn *quic.Conn
	done  chan struct{}
	err   error
	once  sync.Once
}

func newZeroRttAuthState(qconn *quic.Conn) *zeroRttAuthState {
	return &zeroRttAuthState{
		qconn: qconn,
		done:  make(chan struct{}),
	}
}

func (s *zeroRttAuthState) finish(err error) {
	s.once.Do(func() {
		s.err = err
		close(s.done)
	})
}

func (s *zeroRttAuthState) isDone() bool {
	if s == nil {
		return true
	}
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

type interConn struct {
	stream *quic.Stream
	local  net.Addr
	remote net.Addr

	client bool
	user   *protocol.MemoryUser
	lock   chan struct{}
	mu     sync.Mutex

	earlyAuth     *zeroRttAuthState
	earlyBuf      []byte
	earlyOverflow bool
}

func (c *interConn) unlock() {
	<-c.lock
}

func (c *interConn) User() *protocol.MemoryUser {
	return c.user
}

func (c *interConn) replayAfter0RTTRejected(origStream *quic.Stream) error {
	c.mu.Lock()
	if c.stream != origStream {
		c.mu.Unlock()
		return nil
	}
	auth := c.earlyAuth
	c.mu.Unlock()
	if auth == nil {
		return quic.Err0RTTRejected
	}
	<-auth.done
	if auth.err != nil {
		return auth.err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stream != origStream {
		return nil
	}
	if c.earlyOverflow {
		c.earlyAuth = nil
		c.earlyBuf = nil
		return quic.Err0RTTRejected
	}
	newStream, err := auth.qconn.OpenStream()
	if err != nil {
		return err
	}
	if len(c.earlyBuf) > 0 {
		if _, err := newStream.Write(c.earlyBuf); err != nil {
			newStream.CancelRead(0)
			newStream.CancelWrite(0)
			return err
		}
	}
	c.stream = newStream
	c.earlyAuth = nil
	c.earlyBuf = nil
	return nil
}

func (c *interConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	s := c.stream
	hasEarly := c.earlyAuth != nil
	c.mu.Unlock()

	n, err := s.Read(b)
	if err == nil {
		if hasEarly {
			c.lock <- struct{}{}
			c.mu.Lock()
			c.earlyAuth = nil
			c.earlyBuf = nil
			c.mu.Unlock()
			c.unlock()
		}
		return n, nil
	}
	if hasEarly && stderrors.Is(err, quic.Err0RTTRejected) {
		c.lock <- struct{}{}
		replayErr := c.replayAfter0RTTRejected(s)
		if replayErr != nil {
			c.unlock()
			return 0, replayErr
		}
		c.mu.Lock()
		s = c.stream
		c.mu.Unlock()
		c.unlock()
		return s.Read(b)
	}
	return n, err
}

func (c *interConn) Write(b []byte) (int, error) {
	c.lock <- struct{}{}
	defer c.unlock()

	data := b
	if c.client {
		c.client = false
		data = append(quicvarint.Append(nil, FrameTypeTCPRequest), b...)
	}

	c.mu.Lock()
	if c.earlyAuth != nil {
		if len(c.earlyBuf)+len(data) <= maxZeroRttReplayBytes {
			c.earlyBuf = append(c.earlyBuf, data...)
		} else {
			c.earlyOverflow = true
		}
	}
	s := c.stream
	hasEarly := c.earlyAuth != nil
	c.mu.Unlock()

	_, err := s.Write(data)
	if err != nil && hasEarly && stderrors.Is(err, quic.Err0RTTRejected) {
		if replayErr := c.replayAfter0RTTRejected(s); replayErr != nil {
			return 0, replayErr
		}
		return len(b), nil
	}
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c *interConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	select {
	case c.lock <- struct{}{}:
		defer c.unlock()
	default:
		c.stream.CancelRead(0)
		c.stream.CancelWrite(0)
		return nil
	}
	c.stream.CancelRead(0)
	return c.stream.Close()
}

func (c *interConn) LocalAddr() net.Addr {
	return c.local
}

func (c *interConn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *interConn) SetDeadline(t time.Time) error {
	return c.stream.SetDeadline(t)
}

func (c *interConn) SetReadDeadline(t time.Time) error {
	return c.stream.SetReadDeadline(t)
}

func (c *interConn) SetWriteDeadline(t time.Time) error {
	return c.stream.SetWriteDeadline(t)
}

type InterConn struct {
	local  net.Addr
	remote net.Addr

	id     uint32
	ch     chan []byte
	time   time.Time
	mutex  sync.Mutex
	closed bool

	write func(p []byte) error
	close func()
	user  *protocol.MemoryUser
}

func (i *InterConn) User() *protocol.MemoryUser {
	return i.user
}

func (c *InterConn) Time() time.Time {
	c.mutex.Lock()
	v := c.time
	c.mutex.Unlock()
	return v
}

func (c *InterConn) Update() {
	c.mutex.Lock()
	c.time = time.Now()
	c.mutex.Unlock()
}

func (c *InterConn) Read(p []byte) (int, error) {
	b, ok := <-c.ch
	if ok {
		c.Update()
		return copy(p, b), nil
	}
	return 0, io.EOF
}

func (c *InterConn) Write(p []byte) (int, error) {
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	binary.BigEndian.PutUint32(p, c.id)
	if err := c.write(p); err != nil {
		return 0, err
	}
	c.Update()
	return len(p), nil
}

func (c *InterConn) Close() error {
	c.close()
	return nil
}

func (c *InterConn) LocalAddr() net.Addr {
	return c.local
}

func (c *InterConn) RemoteAddr() net.Addr {
	return c.remote
}

func (c *InterConn) SetDeadline(t time.Time) error {
	return nil
}

func (c *InterConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *InterConn) SetWriteDeadline(t time.Time) error {
	return nil
}

type udpSessionManager struct {
	sync.RWMutex

	conn   *quic.Conn
	m      map[uint32]*InterConn
	next   uint32
	closed bool

	addConn        internet.ConnHandler
	udpIdleTimeout time.Duration
	user           *protocol.MemoryUser
}

func (m *udpSessionManager) close(udpConn *InterConn) {
	if !udpConn.closed {
		udpConn.closed = true
		close(udpConn.ch)
		delete(m.m, udpConn.id)
	}
}

func (m *udpSessionManager) clean() {
	ticker := time.NewTicker(idleCleanupInterval)
	defer ticker.Stop()

	for range ticker.C {
		if m.closed {
			return
		}

		m.RLock()
		now := time.Now()
		timeoutConn := make([]*InterConn, 0, len(m.m))
		for _, udpConn := range m.m {
			if now.Sub(udpConn.Time()) > m.udpIdleTimeout {
				timeoutConn = append(timeoutConn, udpConn)
			}
		}
		m.RUnlock()

		for _, udpConn := range timeoutConn {
			m.Lock()
			m.close(udpConn)
			m.Unlock()
		}
	}
}

func (m *udpSessionManager) run() {
	for {
		d, err := m.conn.ReceiveDatagram(context.Background())
		if err != nil {
			break
		}

		if len(d) < 4 {
			continue
		}
		id := binary.BigEndian.Uint32(d[:4])

		m.feed(id, d)
	}

	m.Lock()
	defer m.Unlock()

	m.closed = true

	for _, udpConn := range m.m {
		m.close(udpConn)
	}
}

func (m *udpSessionManager) udp() (*InterConn, error) {
	m.Lock()
	defer m.Unlock()

	if m.closed {
		return nil, errors.New("closed")
	}

	udpConn := &InterConn{
		local:  m.conn.LocalAddr(),
		remote: m.conn.RemoteAddr(),

		id: m.next,
		ch: make(chan []byte, udpMessageChanSize),
	}
	udpConn.write = m.conn.SendDatagram
	udpConn.close = func() {
		m.Lock()
		m.close(udpConn)
		m.Unlock()
	}
	m.m[m.next] = udpConn
	m.next++

	return udpConn, nil
}

func (m *udpSessionManager) feed(id uint32, d []byte) {
	m.RLock()
	udpConn, ok := m.m[id]
	if ok {
		select {
		case udpConn.ch <- d:
		default:
		}
		m.RUnlock()
		return
	}
	m.RUnlock()

	if m.addConn == nil {
		return
	}

	m.Lock()
	defer m.Unlock()

	udpConn, ok = m.m[id]
	if !ok {
		udpConn = &InterConn{
			local:  m.conn.LocalAddr(),
			remote: m.conn.RemoteAddr(),

			id:   id,
			ch:   make(chan []byte, udpMessageChanSize),
			time: time.Now(),
		}
		udpConn.write = m.conn.SendDatagram
		udpConn.close = func() {
			m.Lock()
			m.close(udpConn)
			m.Unlock()
		}
		udpConn.user = m.user
		m.m[id] = udpConn
		m.addConn(udpConn)
	}

	select {
	case udpConn.ch <- d:
	default:
	}
}
