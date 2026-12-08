package internet

import (
	"net"
	"sync/atomic"
)

const tfoSplitWriteMaxLen = 1460

// TFOSplitWriteConn wraps a TCP net.Conn so that the first non-empty write of
// size [2, 1460] bytes is issued as two back-to-back Write calls. This prevents
// small initial requests from completing inside a single TFO SYN packet with no
// post-SYN payload, avoiding broken NAT/firewall TFO state machines while
// keeping TFO 0-RTT active.
type TFOSplitWriteConn struct {
	net.Conn
	firstWriteDone atomic.Bool
}

// NewTFOSplitWriteConn returns a TFOSplitWriteConn wrapping conn.
func NewTFOSplitWriteConn(conn net.Conn) *TFOSplitWriteConn {
	return &TFOSplitWriteConn{Conn: conn}
}

// RawConn returns the underlying net.Conn.
func (c *TFOSplitWriteConn) RawConn() net.Conn {
	return c.Conn
}

// FirstWriteDone reports whether the initial write has already occurred.
func (c *TFOSplitWriteConn) FirstWriteDone() bool {
	return c.firstWriteDone.Load()
}

// CloseWrite delegates half-close to the underlying connection if supported.
func (c *TFOSplitWriteConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// Write splits the first write in [2, tfoSplitWriteMaxLen] bytes into two
// consecutive writes without sleeping. Subsequent writes and larger writes
// pass directly through to the underlying connection.
func (c *TFOSplitWriteConn) Write(p []byte) (int, error) {
	if len(p) == 0 || c.firstWriteDone.Load() {
		return c.Conn.Write(p)
	}
	if c.firstWriteDone.CompareAndSwap(false, true) && len(p) >= 2 && len(p) <= tfoSplitWriteMaxLen {
		split := len(p) / 2
		n1, err := c.Conn.Write(p[:split])
		if err != nil || n1 < split {
			return n1, err
		}
		n2, err := c.Conn.Write(p[split:])
		return n1 + n2, err
	}
	return c.Conn.Write(p)
}
