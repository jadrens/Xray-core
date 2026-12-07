package outbound

import (
	"context"
	"crypto/ecdh"
	goerrors "errors"
	"io"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tcp"
)

const (
	clientNonTLS13TTL         = 10 * time.Minute
	clientNonTLS13MaxEntries  = 4096
	clientMaxFirstWriteBytes  = 16384 + 5
	clientFirstWriteTimeout   = 500 * time.Millisecond
	clientSpliceWriteTimeout  = 6 * time.Second
	clientSpliceProbeTimeout  = 10 * time.Second
)

type clientNonTLS13Key struct {
	addr string
	port uint16
}

type clientNonTLS13Cache struct {
	mu      sync.RWMutex
	entries map[clientNonTLS13Key]time.Time
}

func newClientNonTLS13Cache() *clientNonTLS13Cache {
	return &clientNonTLS13Cache{
		entries: make(map[clientNonTLS13Key]time.Time),
	}
}

func makeClientNonTLS13Key(dest net.Destination) clientNonTLS13Key {
	var host string
	if dest.Address != nil {
		if dest.Address.Family().IsDomain() {
			host = strings.ToLower(strings.TrimSuffix(dest.Address.Domain(), "."))
		} else {
			host = dest.Address.String()
		}
	}
	return clientNonTLS13Key{addr: host, port: uint16(dest.Port)}
}

func (c *clientNonTLS13Cache) has(dest net.Destination, now time.Time) bool {
	if c == nil || !dest.IsValid() || dest.Address == nil {
		return false
	}
	key := makeClientNonTLS13Key(dest)
	c.mu.RLock()
	exp, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		return false
	}
	if !now.Before(exp) {
		c.mu.Lock()
		if curExp, stillOK := c.entries[key]; stillOK && !now.Before(curExp) {
			delete(c.entries, key)
		}
		c.mu.Unlock()
		return false
	}
	return true
}

func (c *clientNonTLS13Cache) mark(dest net.Destination, now time.Time) {
	if c == nil || !dest.IsValid() || dest.Address == nil {
		return
	}
	key := makeClientNonTLS13Key(dest)
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= clientNonTLS13MaxEntries {
		for k, exp := range c.entries {
			if !now.Before(exp) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= clientNonTLS13MaxEntries {
			for k := range c.entries {
				delete(c.entries, k)
				if len(c.entries) < clientNonTLS13MaxEntries {
					break
				}
			}
		}
	}
	c.entries[key] = now.Add(clientNonTLS13TTL)
}

type echSpliceClientState struct {
	serverPub *ecdh.PublicKey
	secret    string
	coverSNI  string
	nonTLS13  *clientNonTLS13Cache
}

func newECHSpliceClientState(streamSettings *internet.MemoryStreamConfig, hasEncryption bool) *echSpliceClientState {
	if hasEncryption || streamSettings == nil || streamSettings.ProtocolName != "tcp" {
		return nil
	}
	if tcpCfg, ok := streamSettings.ProtocolSettings.(*tcp.Config); ok && tcpCfg != nil && tcpCfg.HeaderSettings != nil {
		return nil
	}
	realityCfg := reality.ConfigFromStreamSettings(streamSettings)
	if realityCfg == nil || !realityCfg.EnableEchSplice || len(realityCfg.SpliceSecret) < 8 || len(realityCfg.PublicKey) != 32 || realityCfg.ServerName == "" {
		return nil
	}
	serverPub, err := ecdh.X25519().NewPublicKey(realityCfg.PublicKey)
	if err != nil {
		return nil
	}
	return &echSpliceClientState{
		serverPub: serverPub,
		secret:    realityCfg.SpliceSecret,
		coverSNI:  realityCfg.ServerName,
		nonTLS13:  newClientNonTLS13Cache(),
	}
}

func resolveClientECHTarget(instance *core.Instance, target net.Destination) (net.Destination, reality.SpliceTarget, bool, bool, string) {
	if instance == nil || !target.IsValid() || target.Address == nil || target.Port == 0 {
		return net.Destination{}, reality.SpliceTarget{}, false, false, "invalid destination"
	}
	fdns, _ := instance.GetFeature((*dns.FakeDNSEngine)(nil)).(dns.FakeDNSEngine)
	if fdns == nil {
		return net.Destination{}, reality.SpliceTarget{}, false, false, "FakeDNS is not enabled"
	}

	resolved := target
	fkr0, hasRev0 := fdns.(dns.FakeDNSEngineRev0)

	if resolved.Address.Family().IsDomain() {
		if ip, err := netip.ParseAddr(resolved.Address.Domain()); err == nil {
			ip = ip.Unmap()
			resolved.Address = net.IPAddress(ip.AsSlice())
		}
	}

	if resolved.Address.Family().IsIP() && hasRev0 && fkr0.IsIPInIPPool(resolved.Address) {
		dom := fdns.GetDomainFromFakeDNS(resolved.Address)
		if dom == "" {
			return net.Destination{}, reality.SpliceTarget{}, false, true, "unresolved FakeIP without domain mapping"
		}
		resolved.Address = net.ParseAddress(dom)
	}

	st, err := reality.SpliceTargetFromDestination(resolved)
	if err != nil {
		if resolved.Address.Family().IsIP() {
			return net.Destination{}, reality.SpliceTarget{}, false, true, err.Error()
		}
		return net.Destination{}, reality.SpliceTarget{}, false, false, err.Error()
	}
	return resolved, st, true, false, ""
}

func bytesToMultiBuffer(data []byte) buf.MultiBuffer {
	if len(data) == 0 {
		return nil
	}
	var mb buf.MultiBuffer
	for len(data) > 0 {
		b := buf.New()
		n := copy(b.Extend(buf.Size), data)
		b.Resize(0, int32(n))
		mb = append(mb, b)
		data = data[n:]
	}
	return mb
}

type prefixMultiBufferReader struct {
	prefix buf.MultiBuffer
	reader buf.Reader
	eof    bool
}

func newPrefixMultiBufferReader(prefix []byte, reader buf.Reader, eof bool) buf.Reader {
	if len(prefix) == 0 && !eof {
		return reader
	}
	return &prefixMultiBufferReader{
		prefix: bytesToMultiBuffer(prefix),
		reader: reader,
		eof:    eof,
	}
}

func (r *prefixMultiBufferReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if !r.prefix.IsEmpty() {
		mb := r.prefix
		r.prefix = nil
		return mb, nil
	}
	if r.eof {
		return nil, io.EOF
	}
	return r.reader.ReadMultiBuffer()
}

func (r *prefixMultiBufferReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	if !r.prefix.IsEmpty() {
		mb := r.prefix
		r.prefix = nil
		return mb, nil
	}
	if r.eof {
		return nil, io.EOF
	}
	if tr, ok := r.reader.(buf.TimeoutReader); ok {
		return tr.ReadMultiBufferTimeout(timeout)
	}
	return r.reader.ReadMultiBuffer()
}

func (r *prefixMultiBufferReader) Interrupt() {
	buf.ReleaseMulti(r.prefix)
	r.prefix = nil
	common.Interrupt(r.reader)
}

func writeAllBytes(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func (h *Handler) tryProcessECHSplice(
	ctx context.Context,
	link *transport.Link,
	dialer internet.Dialer,
	rec *protocol.ServerSpec,
	ob *session.Outbound,
	sessionPolicy policy.Session,
) (handled bool, replayReader buf.Reader, disableXTLS bool, err error) {
	resolvedDest, spliceTarget, ok, hardBlock, reason := resolveClientECHTarget(h.instance, ob.Target)
	if hardBlock {
		return true, nil, false, errors.New("REALITY ECH-Splice blocked unresolved FakeIP: ", reason)
	}
	if !ok {
		return false, nil, false, nil
	}

	if h.echSplice.nonTLS13.has(resolvedDest, time.Now()) {
		return false, nil, true, nil
	}

	timeoutReader, ok := link.Reader.(buf.TimeoutReader)
	if !ok {
		return false, nil, false, nil
	}

	var firstBuf []byte
	var hitEOF bool
	var verdict reality.FirstWriteVerdict
	var recLen int

	for len(firstBuf) < clientMaxFirstWriteBytes {
		mb, rerr := timeoutReader.ReadMultiBufferTimeout(clientFirstWriteTimeout)
		if !mb.IsEmpty() {
			for _, b := range mb {
				if b.Len() > 0 {
					firstBuf = append(firstBuf, b.Bytes()...)
				}
			}
			buf.ReleaseMulti(mb)
		}
		if rerr != nil {
			if errors.Cause(rerr) == io.EOF {
				hitEOF = true
			} else if len(firstBuf) == 0 {
				// Server-speaks-first timeout or cancellation -> fallback without blocking.
				return false, nil, false, nil
			} else {
				return false, newPrefixMultiBufferReader(firstBuf, link.Reader, false), false, nil
			}
		}

		verdict, recLen, _ = reality.InspectClientFirstWrite(firstBuf)
		if verdict != reality.FirstWriteNeedMore || hitEOF {
			break
		}
	}

	switch verdict {
	case reality.FirstWriteTLS13:
		// proceed with ECH-Splice below
	case reality.FirstWriteTLSNon13:
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), true, nil
	default:
		// FirstWriteNonTLS, FirstWriteBypassTLS13 (PSK/early_data), or oversized incomplete ClientHello.
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, nil
	}

	if recLen <= 0 || recLen > len(firstBuf) {
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, nil
	}

	origCH := firstBuf[:recLen]
	trailing := firstBuf[recLen:]
	maskedCH, mErr := reality.MaskECHClientHello(
		origCH,
		h.echSplice.serverPub,
		h.echSplice.secret,
		h.echSplice.coverSNI,
		spliceTarget,
		time.Now(),
	)
	if mErr != nil {
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, nil
	}

	rawConn, dErr := dialer.Dial(reality.ContextWithSkipClientHandshake(ctx), rec.Destination)
	if dErr != nil {
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, nil
	}

	_ = rawConn.SetWriteDeadline(time.Now().Add(clientSpliceWriteTimeout))
	if wErr := writeAllBytes(rawConn, maskedCH); wErr != nil {
		_ = rawConn.Close()
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, nil
	}
	if len(trailing) > 0 {
		if wErr := writeAllBytes(rawConn, trailing); wErr != nil {
			_ = rawConn.Close()
			return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, nil
		}
	}
	_ = rawConn.SetWriteDeadline(time.Time{})

	shBytes, kind, shErr := reality.ReadSpliceServerHello(rawConn, clientSpliceProbeTimeout)
	switch kind {
	case reality.SHTLS13:
		// Spliced TLS 1.3 confirmed!
	case reality.SHHRR:
		_ = rawConn.Close()
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, nil
	case reality.SHNonTLS13:
		_ = rawConn.Close()
		h.echSplice.nonTLS13.mark(resolvedDest, time.Now())
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), true, nil
	default:
		_ = rawConn.Close()
		if len(shBytes) == 0 && (errors.Cause(shErr) == io.EOF || goerrors.Is(shErr, io.EOF)) {
			h.echSplice.nonTLS13.mark(resolvedDest, time.Now())
			return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), true, nil
		}
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, nil
	}

	// Send confirmed ServerHello downstream before splicing remaining bytes.
	if wErr := link.Writer.WriteMultiBuffer(bytesToMultiBuffer(shBytes)); wErr != nil {
		_ = rawConn.Close()
		return true, nil, false, wErr
	}
	_ = rawConn.SetDeadline(time.Time{})
	ob.CanSpliceCopy = 1

	errors.LogInfo(ctx, "REALITY ECH-Splice client: spliced ", resolvedDest, " via ", rec.Destination.NetAddr(), " (TLS 1.3 confirmed)")

	var newCtx context.Context
	var newCancel context.CancelFunc
	if session.TimeoutOnlyFromContext(ctx) {
		newCtx, newCancel = context.WithCancel(context.Background())
	}
	relayCtx, cancel := context.WithCancel(ctx)
	timer := signal.CancelAfterInactivity(relayCtx, func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
	}, sessionPolicy.Timeouts.ConnectionIdle)
	if newCtx != nil {
		relayCtx = newCtx
	}
	defer func() {
		cancel()
		if newCancel != nil {
			newCancel()
		}
		_ = rawConn.Close()
	}()

	uplinkReader := link.Reader
	if hitEOF {
		uplinkReader = newPrefixMultiBufferReader(nil, link.Reader, true)
	}

	var downlinkDone atomic.Bool
	uplink := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		if err := buf.Copy(uplinkReader, buf.NewWriter(rawConn), buf.UpdateActivity(timer)); err != nil {
			if downlinkDone.Load() && goerrors.Is(errors.Cause(err), io.ErrClosedPipe) {
				return nil
			}
			return errors.New("failed to transfer spliced uplink").Base(err)
		}
		iConn := stat.TryUnwrapStatsConn(rawConn)
		if cw, ok := iConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		return nil
	}

	downlink := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.UplinkOnly)
		if inbound := session.InboundFromContext(ctx); inbound != nil && inbound.Conn != nil && proxy.IsRAWTransportWithoutSecurity(rawConn) {
			if err := proxy.CopyRawConnIfExist(ctx, rawConn, inbound.Conn, link.Writer, timer, inbound.Timer); err != nil {
				return err
			}
			downlinkDone.Store(true)
			return nil
		}
		if err := buf.Copy(buf.NewReader(rawConn), link.Writer, buf.UpdateActivity(timer)); err != nil {
			return errors.New("failed to transfer spliced downlink").Base(err)
		}
		downlinkDone.Store(true)
		return nil
	}

	if rErr := task.Run(relayCtx, uplink, task.OnSuccess(downlink, task.Close(link.Writer))); rErr != nil {
		if downlinkDone.Load() && goerrors.Is(errors.Cause(rErr), io.ErrClosedPipe) {
			return true, nil, false, nil
		}
		return true, nil, false, errors.New("spliced connection ends").Base(rErr)
	}
	return true, nil, false, nil
}
