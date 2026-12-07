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
	clientNonTLS13TTL        = 10 * time.Minute
	clientSkipSpliceTTL      = 30 * time.Second
	clientNonTLS13MaxEntries = 4096
	clientMaxFirstWriteBytes = 16384 + 5
	clientFirstWriteTimeout  = 500 * time.Millisecond
	clientSpliceWriteTimeout = 6 * time.Second
	clientSpliceProbeTimeout = 10 * time.Second

	echBreakerWindow    = 30 * time.Second
	echBreakerThreshold = 2
	echBreakerBaseOpen  = 30 * time.Second
	echBreakerMaxOpen   = 5 * time.Minute
)

type clientNonTLS13Key struct {
	addr string
	port uint16
}

type clientNonTLS13Cache struct {
	mu      sync.RWMutex
	ttl     time.Duration
	entries map[clientNonTLS13Key]time.Time
}

func newClientNonTLS13Cache(ttl time.Duration) *clientNonTLS13Cache {
	return &clientNonTLS13Cache{
		ttl:     ttl,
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
	ttl := c.ttl
	if ttl <= 0 {
		ttl = clientNonTLS13TTL
	}
	c.entries[key] = now.Add(ttl)
}

type echCircuitBreaker struct {
	mu               sync.Mutex
	consecutiveFails int
	firstFailAt      time.Time
	openUntil        time.Time
	backoff          time.Duration
}

func newECHCircuitBreaker() *echCircuitBreaker {
	return &echCircuitBreaker{}
}

func (b *echCircuitBreaker) isOpen(now time.Time) bool {
	if b == nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.openUntil.IsZero() && now.Before(b.openUntil)
}

func (b *echCircuitBreaker) recordSuccess() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.consecutiveFails = 0
	b.firstFailAt = time.Time{}
	b.openUntil = time.Time{}
	b.backoff = 0
	b.mu.Unlock()
}

func (b *echCircuitBreaker) recordFailure(now time.Time) (bool, time.Duration) {
	if b == nil {
		return false, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.openUntil.IsZero() && now.Before(b.openUntil) {
		return false, time.Until(b.openUntil)
	}
	if b.firstFailAt.IsZero() || now.Sub(b.firstFailAt) > echBreakerWindow {
		b.consecutiveFails = 1
		b.firstFailAt = now
		return false, 0
	}
	b.consecutiveFails++
	if b.consecutiveFails >= echBreakerThreshold {
		if b.backoff <= 0 {
			b.backoff = echBreakerBaseOpen
		} else {
			b.backoff *= 2
			if b.backoff > echBreakerMaxOpen {
				b.backoff = echBreakerMaxOpen
			}
		}
		b.openUntil = now.Add(b.backoff)
		b.consecutiveFails = 0
		b.firstFailAt = time.Time{}
		return true, b.backoff
	}
	return false, 0
}

type postSHTracker struct {
	settled     bool
	shDelivered bool
	uplinkBytes int
	appRecords  int
	skipBytes   int
	pending     []byte
	splicedAt   time.Time
}

func (t *postSHTracker) feed(p []byte) (settledNow bool, isFailure bool) {
	if t.settled || len(p) == 0 {
		return false, false
	}
	t.uplinkBytes += len(p)
	b := p
	if len(t.pending) > 0 {
		merged := make([]byte, len(t.pending)+len(p))
		copy(merged, t.pending)
		copy(merged[len(t.pending):], p)
		t.pending = nil
		b = merged
	}
	for len(b) > 0 {
		if t.skipBytes > 0 {
			n := t.skipBytes
			if n > len(b) {
				n = len(b)
			}
			t.skipBytes -= n
			b = b[n:]
			continue
		}
		ct := b[0]
		if ct != 0x14 && ct != 0x15 && ct != 0x17 {
			t.settled = true
			return true, false
		}
		if len(b) < 5 {
			t.pending = append([]byte(nil), b...)
			break
		}
		if b[1] != 0x03 || b[2] < 0x01 || b[2] > 0x04 {
			t.settled = true
			return true, false
		}
		recLen := int(b[3])<<8 | int(b[4])
		if ct == 0x14 {
			if recLen != 1 {
				t.settled = true
				return true, false
			}
			if len(b) < 6 {
				t.pending = append([]byte(nil), b...)
				break
			}
			b = b[6:]
			continue
		}
		if ct == 0x15 {
			if recLen != 2 {
				t.settled = true
				return true, false
			}
			if len(b) < 7 {
				t.pending = append([]byte(nil), b...)
				break
			}
			t.settled = true
			if b[5] == 0x02 && b[6] != 0x00 {
				return true, true
			}
			return true, false
		}
		// ct == 0x17: ApplicationData / encrypted TLS 1.3 handshake or alert.
		t.appRecords++
		if t.appRecords == 1 && recLen >= 17 && recLen <= 24 {
			t.settled = true
			return true, true
		}
		if t.appRecords >= 2 || t.uplinkBytes > 128 {
			t.settled = true
			return true, false
		}
		totalRec := 5 + recLen
		if len(b) >= totalRec {
			b = b[totalRec:]
		} else {
			t.skipBytes = totalRec - len(b)
			b = nil
		}
	}
	if t.uplinkBytes > 128 {
		t.settled = true
		return true, false
	}
	return false, false
}

func (t *postSHTracker) onTeardown(now time.Time) bool {
	if t.settled {
		return false
	}
	t.settled = true
	return t.shDelivered && t.uplinkBytes > 0 && t.appRecords <= 1 && t.uplinkBytes <= 128 && now.Sub(t.splicedAt) < 5*time.Second
}

type postSHInspectWriter struct {
	ctx     context.Context
	raw     buf.Writer
	cb      *echCircuitBreaker
	tracker postSHTracker
}

func (w *postSHInspectWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if !w.tracker.settled && w.cb != nil {
		for _, b := range mb {
			if b.Len() == 0 {
				continue
			}
			settledNow, isFailure := w.tracker.feed(b.Bytes())
			if settledNow {
				if isFailure {
					if opened, openFor := w.cb.recordFailure(time.Now()); opened {
						errors.LogWarning(w.ctx, "REALITY ECH-Splice: post-ServerHello fatal TLS alert (possible config/secret mismatch or cover-site hijack); opening circuit breaker for ", openFor)
					}
				} else {
					w.cb.recordSuccess()
				}
				break
			}
		}
	}
	return w.raw.WriteMultiBuffer(mb)
}

func (w *postSHInspectWriter) checkTeardown(now time.Time) {
	if w.cb != nil && w.tracker.onTeardown(now) {
		if opened, openFor := w.cb.recordFailure(now); opened {
			errors.LogWarning(w.ctx, "REALITY ECH-Splice: post-ServerHello early teardown (possible config/secret mismatch or cover-site hijack); opening circuit breaker for ", openFor)
		}
	}
}

type echSpliceClientState struct {
	serverPub  *ecdh.PublicKey
	secret     string
	coverSNI   string
	nonTLS13   *clientNonTLS13Cache
	skipSplice *clientNonTLS13Cache
	cb         *echCircuitBreaker
}

func newECHSpliceClientState(streamSettings *internet.MemoryStreamConfig, hasEncryption bool) *echSpliceClientState {
	if hasEncryption || streamSettings == nil || streamSettings.ProtocolName != "tcp" {
		return nil
	}
	if tcpCfg, ok := streamSettings.ProtocolSettings.(*tcp.Config); ok && tcpCfg != nil && tcpCfg.HeaderSettings != nil {
		return nil
	}
	realityCfg := reality.ConfigFromStreamSettings(streamSettings)
	if realityCfg == nil || !realityCfg.EnableEchSplice || len(realityCfg.SpliceSecret) < 8 || len(realityCfg.PublicKey) != 32 {
		return nil
	}
	if len(realityCfg.ServerName) == 0 || len(realityCfg.ServerName) > 255 || strings.ContainsAny(realityCfg.ServerName, "\r\n\t /\\[]%") {
		return nil
	}
	if _, err := netip.ParseAddr(realityCfg.ServerName); err == nil {
		return nil
	}
	serverPub, err := ecdh.X25519().NewPublicKey(realityCfg.PublicKey)
	if err != nil {
		return nil
	}
	return &echSpliceClientState{
		serverPub:  serverPub,
		secret:     realityCfg.SpliceSecret,
		coverSNI:   realityCfg.ServerName,
		nonTLS13:   newClientNonTLS13Cache(clientNonTLS13TTL),
		skipSplice: newClientNonTLS13Cache(clientSkipSpliceTTL),
		cb:         newECHCircuitBreaker(),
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
			if ip.IsValid() && !ip.Is4In6() {
				resolved.Address = net.IPAddress(ip.AsSlice())
			}
		}
	}

	isFake := false
	if resolved.Address.Family().IsIP() && hasRev0 && fkr0.IsIPInIPPool(resolved.Address) {
		isFake = true
		dom := fdns.GetDomainFromFakeDNS(resolved.Address)
		if dom == "" {
			return net.Destination{}, reality.SpliceTarget{}, false, true, "unresolved FakeIP without domain mapping"
		}
		resolved.Address = net.ParseAddress(dom)
	}

	st, err := reality.SpliceTargetFromDestination(resolved)
	if err != nil {
		if isFake {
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
	mu     sync.Mutex
	prefix []byte
	reader buf.Reader
	eof    bool
}

func newPrefixMultiBufferReader(prefix []byte, reader buf.Reader, eof bool) buf.Reader {
	if len(prefix) == 0 && !eof {
		return reader
	}
	var cp []byte
	if len(prefix) > 0 {
		cp = append([]byte(nil), prefix...)
	}
	return &prefixMultiBufferReader{
		prefix: cp,
		reader: reader,
		eof:    eof,
	}
}

func (r *prefixMultiBufferReader) takePrefix() (buf.MultiBuffer, bool) {
	r.mu.Lock()
	p := r.prefix
	r.prefix = nil
	eof := r.eof
	r.mu.Unlock()
	if len(p) > 0 {
		return bytesToMultiBuffer(p), false
	}
	return nil, eof
}

func (r *prefixMultiBufferReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if mb, eof := r.takePrefix(); mb != nil {
		return mb, nil
	} else if eof {
		return nil, io.EOF
	}
	return r.reader.ReadMultiBuffer()
}

func (r *prefixMultiBufferReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	if mb, eof := r.takePrefix(); mb != nil {
		return mb, nil
	} else if eof {
		return nil, io.EOF
	}
	if tr, ok := r.reader.(buf.TimeoutReader); ok {
		return tr.ReadMultiBufferTimeout(timeout)
	}
	return r.reader.ReadMultiBuffer()
}

func (r *prefixMultiBufferReader) Interrupt() {
	r.mu.Lock()
	r.prefix = nil
	r.mu.Unlock()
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
) (handled bool, replayReader buf.Reader, disableXTLS bool, firstWriteTimedOut bool, err error) {
	resolvedDest, spliceTarget, ok, hardBlock, reason := resolveClientECHTarget(h.instance, ob.Target)
	if hardBlock {
		return true, nil, false, false, errors.New("REALITY ECH-Splice blocked unresolved FakeIP: ", reason)
	}
	if !ok {
		return false, nil, false, false, nil
	}
	if resolvedDest != ob.Target {
		ob.Target = resolvedDest
	}

	now := time.Now()
	if h.echSplice.cb.isOpen(now) || h.echSplice.skipSplice.has(resolvedDest, now) {
		return false, nil, false, false, nil
	}
	if h.echSplice.nonTLS13.has(resolvedDest, now) {
		return false, nil, true, false, nil
	}

	timeoutReader, ok := link.Reader.(buf.TimeoutReader)
	if !ok {
		return false, nil, false, false, nil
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
			cause := errors.Cause(rerr)
			if cause == io.EOF {
				if len(firstBuf) == 0 {
					return true, nil, false, false, nil
				}
				hitEOF = true
			} else if len(firstBuf) == 0 {
				if cause == buf.ErrReadTimeout {
					// Server-speaks-first timeout -> fallback immediately without another 500ms wait.
					return false, nil, false, true, nil
				}
				return true, nil, false, false, rerr
			} else {
				return false, newPrefixMultiBufferReader(firstBuf, link.Reader, false), false, false, nil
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
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), true, false, nil
	default:
		// FirstWriteNonTLS, FirstWriteBypassTLS13 (PSK/early_data), or oversized incomplete ClientHello.
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, false, nil
	}

	if recLen <= 0 || recLen > len(firstBuf) {
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, false, nil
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
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, false, nil
	}

	rawConn, dErr := dialer.Dial(reality.ContextWithSkipClientHandshake(ctx), rec.Destination)
	if dErr != nil {
		return true, nil, false, false, dErr
	}

	probeCtx, probeCancel := context.WithTimeout(ctx, clientSpliceProbeTimeout)
	stopProbeCancel := context.AfterFunc(probeCtx, func() {
		_ = rawConn.Close()
	})

	_ = rawConn.SetWriteDeadline(time.Now().Add(clientSpliceWriteTimeout))
	if wErr := writeAllBytes(rawConn, maskedCH); wErr != nil {
		stopProbeCancel()
		probeCancel()
		_ = rawConn.Close()
		if ctx.Err() != nil {
			return true, nil, false, false, ctx.Err()
		}
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, false, nil
	}
	if len(trailing) > 0 {
		if wErr := writeAllBytes(rawConn, trailing); wErr != nil {
			stopProbeCancel()
			probeCancel()
			_ = rawConn.Close()
			if ctx.Err() != nil {
				return true, nil, false, false, ctx.Err()
			}
			return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, false, nil
		}
	}
	_ = rawConn.SetWriteDeadline(time.Time{})

	shBytes, kind, shErr := reality.ReadSpliceServerHello(rawConn, clientSpliceProbeTimeout)
	stopProbeCancel()
	probeCancel()

	switch kind {
	case reality.SHTLS13:
		if ctx.Err() != nil {
			_ = rawConn.Close()
			return true, nil, false, false, ctx.Err()
		}
		// Spliced TLS 1.3 confirmed!
	case reality.SHHRR, reality.SHAlert:
		_ = rawConn.Close()
		if ctx.Err() != nil {
			return true, nil, false, false, ctx.Err()
		}
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, false, nil
	case reality.SHNonTLS13:
		_ = rawConn.Close()
		if ctx.Err() != nil {
			return true, nil, false, false, ctx.Err()
		}
		h.echSplice.nonTLS13.mark(resolvedDest, time.Now())
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), true, false, nil
	default:
		_ = rawConn.Close()
		if ctx.Err() != nil {
			return true, nil, false, false, ctx.Err()
		}
		if len(shBytes) == 0 && (errors.Cause(shErr) == io.EOF || goerrors.Is(shErr, io.EOF)) {
			h.echSplice.skipSplice.mark(resolvedDest, time.Now())
		}
		return false, newPrefixMultiBufferReader(firstBuf, link.Reader, hitEOF), false, false, nil
	}

	// Send confirmed ServerHello downstream before splicing remaining bytes.
	if wErr := link.Writer.WriteMultiBuffer(bytesToMultiBuffer(shBytes)); wErr != nil {
		_ = rawConn.Close()
		return true, nil, false, false, wErr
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
	defer timer.SetTimeout(0)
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
	uplinkWriter := &postSHInspectWriter{
		ctx: ctx,
		raw: buf.NewWriter(rawConn),
		cb:  h.echSplice.cb,
		tracker: postSHTracker{
			shDelivered: true,
			splicedAt:   time.Now(),
		},
	}
	uplink := func() error {
		defer timer.SetTimeout(sessionPolicy.Timeouts.DownlinkOnly)
		if err := buf.Copy(uplinkReader, uplinkWriter, buf.UpdateActivity(timer)); err != nil {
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

	rErr := task.Run(relayCtx, uplink, task.OnSuccess(downlink, task.Close(link.Writer)))
	uplinkWriter.checkTeardown(time.Now())
	if rErr != nil {
		if downlinkDone.Load() && goerrors.Is(errors.Cause(rErr), io.ErrClosedPipe) {
			return true, nil, false, false, nil
		}
		return true, nil, false, false, errors.New("spliced connection ends").Base(rErr)
	}
	return true, nil, false, false, nil
}
