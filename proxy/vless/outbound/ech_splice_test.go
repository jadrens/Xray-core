package outbound

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	gotls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	stdnet "net"
	"net/netip"
	"testing"
	"time"

	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/dns"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tcp"
	"github.com/xtls/xray-core/transport/pipe"
)

type mockFakeDNS struct {
	pools  []netip.Prefix
	byIP   map[string]string
	closed bool
}

func (m *mockFakeDNS) Type() interface{} { return (*dns.FakeDNSEngine)(nil) }
func (m *mockFakeDNS) Start() error      { return nil }
func (m *mockFakeDNS) Close() error      { m.closed = true; return nil }
func (m *mockFakeDNS) GetFakeIPForDomain(string) []net.Address {
	return nil
}
func (m *mockFakeDNS) GetFakeIPForDomain3(string, bool, bool) []net.Address {
	return nil
}
func (m *mockFakeDNS) GetDomainFromFakeDNS(ip net.Address) string {
	if m.byIP == nil {
		return ""
	}
	return m.byIP[ip.String()]
}
func (m *mockFakeDNS) IsIPInIPPool(ip net.Address) bool {
	if !ip.Family().IsIP() {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip.IP())
	if !ok {
		return false
	}
	addr = addr.Unmap()
	for _, p := range m.pools {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

type testDialer struct {
	serverHandler *reality.SpliceHandler
	onFallback    func(ctx context.Context) (stat.Connection, error)
}

func (d *testDialer) Dial(ctx context.Context, dest net.Destination) (stat.Connection, error) {
	if reality.SkipClientHandshakeFromContext(ctx) {
		c, s := stdnet.Pipe()
		go func() {
			outConn, handled, _ := d.serverHandler.HandleOrPassThrough(s)
			if !handled && outConn != nil {
				_ = outConn.Close()
			}
		}()
		return stat.Connection(c), nil
	}
	if d.onFallback != nil {
		return d.onFallback(ctx)
	}
	return nil, io.EOF
}

func (d *testDialer) DestIpAddress() net.IP { return nil }
func (d *testDialer) SetOutboundGateway(context.Context, *session.Outbound) {
}

func startMockTLSOrigin(t *testing.T, maxVer uint16, dnsName string) uint16 {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := gotls.NewListener(ln, &gotls.Config{
		Certificates: []gotls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   gotls.VersionTLS12,
		MaxVersion:   maxVer,
	})
	go func() {
		for {
			c, aErr := tlsLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn stdnet.Conn) {
				defer conn.Close()
				b := make([]byte, 256)
				n, rErr := conn.Read(b)
				if rErr != nil || n == 0 {
					return
				}
				_, _ = conn.Write([]byte("OK:" + string(b[:n])))
			}(c)
		}
	}()
	t.Cleanup(func() { _ = tlsLn.Close() })
	return uint16(ln.Addr().(*stdnet.TCPAddr).Port)
}

func newTestClientHandler(t *testing.T, pubBytes []byte, secret, coverSNI string, enable bool, withFakeDNS bool) (*Handler, *mockFakeDNS) {
	t.Helper()
	inst, err := core.New(&core.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := inst.AddFeature(policy.DefaultManager{}); err != nil {
		t.Fatal(err)
	}
	var fdns *mockFakeDNS
	if withFakeDNS {
		fdns = &mockFakeDNS{
			pools: []netip.Prefix{
				netip.MustParsePrefix("198.18.0.0/15"),
				netip.MustParsePrefix("2001:2::/48"),
				netip.MustParsePrefix("28.0.0.0/24"),
			},
			byIP: map[string]string{
				"28.0.0.9": "mapped.origin.test",
			},
		}
		if err := inst.AddFeature(fdns); err != nil {
			t.Fatal(err)
		}
	}

	rc := &reality.Config{
		PublicKey:       pubBytes,
		ShortId:         []byte{1, 2, 3, 4, 0, 0, 0, 0},
		ServerName:      coverSNI,
		EnableEchSplice: enable,
		SpliceSecret:    secret,
	}
	memStream := &internet.MemoryStreamConfig{
		ProtocolName:     "tcp",
		ProtocolSettings: &tcp.Config{},
		SecurityType:     "reality",
		SecuritySettings: rc,
	}

	serverSpec := protocol.NewServerSpec(
		net.TCPDestination(net.ParseAddress("127.0.0.1"), 443),
		&protocol.MemoryUser{
			Account: &vless.MemoryAccount{
				ID:   protocol.NewID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}),
				Flow: vless.XRV,
			},
		},
	)

	h := &Handler{
		server:        serverSpec,
		policyManager: inst.GetFeature(policy.ManagerType()).(policy.Manager),
		instance:      inst,
		echSplice:     newECHSpliceClientState(memStream, false),
	}
	return h, fdns
}

func TestResolveClientECHTargetFakeIP(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	hNoDNS, _ := newTestClientHandler(t, priv.PublicKey().Bytes(), "xray-client-secret", "cover.test", true, false)
	if _, _, ok, hardBlock, _ := resolveClientECHTarget(hNoDNS.instance, net.TCPDestination(net.DomainAddress("example.com"), 443)); ok || hardBlock {
		t.Fatalf("expected non-hard fallback without FakeDNS: ok=%v hardBlock=%v", ok, hardBlock)
	}

	h, _ := newTestClientHandler(t, priv.PublicKey().Bytes(), "xray-client-secret", "cover.test", true, true)
	for _, unresolved := range []net.Destination{
		net.TCPDestination(net.ParseAddress("198.18.0.5"), 443),
		net.TCPDestination(net.ParseAddress("2001:2::5"), 443),
		net.TCPDestination(net.ParseAddress("28.0.0.5"), 443),
		net.TCPDestination(net.DomainAddress("28.0.0.5"), 443),
	} {
		if _, _, ok, hardBlock, _ := resolveClientECHTarget(h.instance, unresolved); ok || !hardBlock {
			t.Fatalf("expected unresolved FakeIP %v to hard-block: ok=%v hardBlock=%v", unresolved, ok, hardBlock)
		}
	}

	dest, st, ok, hardBlock, reason := resolveClientECHTarget(h.instance, net.TCPDestination(net.ParseAddress("28.0.0.9"), 443))
	if !ok || hardBlock || dest.Address.Domain() != "mapped.origin.test" || st.Domain != "mapped.origin.test" {
		t.Fatalf("expected mapped FakeIP to resolve domain: ok=%v hard=%v dest=%v reason=%s", ok, hardBlock, dest, reason)
	}
}

func TestXrayOutboundECHSpliceEnableFlagAndE2E(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	secret := "xray-outbound-secret-1"
	coverSNI := "cover.example.com"

	hDisabled, _ := newTestClientHandler(t, priv.PublicKey().Bytes(), secret, coverSNI, false, true)
	if hDisabled.echSplice != nil {
		t.Fatal("expected nil echSpliceClientState when EnableEchSplice=false")
	}

	port13 := startMockTLSOrigin(t, gotls.VersionTLS13, "origin13.test")
	port12 := startMockTLSOrigin(t, gotls.VersionTLS12, "origin12.test")

	srvHandler := reality.NewSpliceHandler(
		&reality.Config{EnableEchSplice: true, SpliceSecret: secret, SpliceMaxTimeDiff: 30000},
		&goreality.Config{PrivateKey: priv, ServerNames: map[string]bool{coverSNI: true}},
		func(ctx context.Context, dest net.Destination) (io.ReadWriteCloser, error) {
			var d stdnet.Dialer
			if dest.Address.Family().IsDomain() {
				dAddr := "127.0.0.1:" + dest.Port.String()
				return d.DialContext(ctx, "tcp", dAddr)
			}
			return d.DialContext(ctx, "tcp", dest.NetAddr())
		},
	)

	h, _ := newTestClientHandler(t, priv.PublicKey().Bytes(), secret, coverSNI, true, true)
	dialer := &testDialer{serverHandler: srvHandler}

	// 1. Successful TLS 1.3 splice through Xray client Handler.Process -> Xray SpliceHandler.
	upR, upW := pipe.New(pipe.WithSizeLimit(64 * 1024))
	dnR, dnW := pipe.New(pipe.WithSizeLimit(64 * 1024))
	clientLink := &transport.Link{Reader: upR, Writer: dnW}

	obCtx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{
		Target: net.TCPDestination(net.DomainAddress("origin13.test"), net.Port(port13)),
	}})
	procDone := make(chan error, 1)
	go func() {
		procDone <- h.Process(obCtx, clientLink, dialer)
	}()

	// Pipe goroutine adapter for standard crypto/tls client on the outbound Link.
	cPipe, sPipe := stdnet.Pipe()
	go func() {
		var tmp [8192]byte
		for {
			n, rErr := sPipe.Read(tmp[:])
			if n > 0 {
				b := buf.New()
				_, _ = b.Write(tmp[:n])
				_ = upW.WriteMultiBuffer(buf.MultiBuffer{b})
			}
			if rErr != nil {
				_ = upW.Close()
				return
			}
		}
	}()
	go func() {
		for {
			mb, rErr := dnR.ReadMultiBuffer()
			if !mb.IsEmpty() {
				for _, b := range mb {
					_, _ = sPipe.Write(b.Bytes())
				}
				buf.ReleaseMulti(mb)
			}
			if rErr != nil {
				_ = sPipe.Close()
				return
			}
		}
	}()

	tlsCli := gotls.Client(cPipe, &gotls.Config{
		ServerName:         "origin13.test",
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
	})
	if err := tlsCli.Handshake(); err != nil {
		t.Fatalf("Xray outbound TLS 1.3 splice handshake failed: %v", err)
	}
	_, _ = tlsCli.Write([]byte("xray-client"))
	resp := make([]byte, 64)
	n, err := tlsCli.Read(resp)
	if err != nil && n == 0 {
		t.Fatalf("Xray outbound read failed: %v", err)
	}
	if string(resp[:n]) != "OK:xray-client" {
		t.Fatalf("unexpected splice response: %q", string(resp[:n]))
	}
	_ = tlsCli.Close()
	if err := <-procDone; err != nil {
		t.Fatalf("Handler.Process returned error: %v", err)
	}

	// 2. TLS 1.2 target aborts cleanly -> tryProcessECHSplice returns replayReader & disableXTLS=true & caches target.
	upR2, upW2 := pipe.New(pipe.WithSizeLimit(64 * 1024))
	_, dnW2 := pipe.New(pipe.WithSizeLimit(64 * 1024))
	chBytes := makeTLS13DummyClientHello(t, "origin12.test")
	b2 := buf.New()
	_, _ = b2.Write(chBytes)
	_ = upW2.WriteMultiBuffer(buf.MultiBuffer{b2})
	_ = upW2.Close()

	ob12 := &session.Outbound{Target: net.TCPDestination(net.DomainAddress("origin12.test"), net.Port(port12))}
	handled12, replay12, dXTLS12, err12 := h.tryProcessECHSplice(
		context.Background(),
		&transport.Link{Reader: upR2, Writer: dnW2},
		dialer,
		h.server,
		ob12,
		h.policyManager.ForLevel(0),
	)
	if err12 != nil || handled12 || !dXTLS12 || replay12 == nil {
		t.Fatalf("expected TLS 1.2 downgrade fallback with disableXTLS=true & replayReader: handled=%v dXTLS=%v replay=%v err=%v",
			handled12, dXTLS12, replay12 != nil, err12)
	}
	var replayed bytes.Buffer
	for {
		mb, rErr := replay12.ReadMultiBuffer()
		for _, b := range mb {
			replayed.Write(b.Bytes())
		}
		buf.ReleaseMulti(mb)
		if rErr != nil {
			break
		}
	}
	if !bytes.Equal(replayed.Bytes(), chBytes) {
		t.Fatalf("replayed ClientHello mismatch: got %d want %d", replayed.Len(), len(chBytes))
	}
	if !h.echSplice.nonTLS13.has(ob12.Target, time.Now()) {
		t.Fatal("expected TLS 1.2 target to be cached in client nonTLS13 cache")
	}

	// 3. Server-speaks-first (client writes nothing within 500ms) -> clean non-blocking fallback.
	upR3, upW3 := pipe.New(pipe.WithSizeLimit(64 * 1024))
	_, dnW3 := pipe.New(pipe.WithSizeLimit(64 * 1024))
	t.Cleanup(func() { _ = upW3.Close() })
	handled3, _, dXTLS3, err3 := h.tryProcessECHSplice(
		context.Background(),
		&transport.Link{Reader: upR3, Writer: dnW3},
		dialer,
		h.server,
		&session.Outbound{Target: net.TCPDestination(net.DomainAddress("smtp.test"), 587)},
		h.policyManager.ForLevel(0),
	)
	if err3 != nil || handled3 || dXTLS3 {
		t.Fatalf("expected clean server-first timeout fallback: handled=%v dXTLS=%v err=%v", handled3, dXTLS3, err3)
	}
}

func makeTLS13DummyClientHello(t *testing.T, sni string) []byte {
	t.Helper()
	c, s := stdnet.Pipe()
	defer c.Close()
	defer s.Close()
	outCh := make(chan []byte, 1)
	go func() {
		b := make([]byte, 4096)
		n, _ := s.Read(b)
		outCh <- append([]byte(nil), b[:n]...)
		_ = s.Close()
	}()
	tc := gotls.Client(c, &gotls.Config{
		ServerName: sni,
		MinVersion: gotls.VersionTLS13,
	})
	_ = tc.Handshake()
	ch := <-outCh
	if len(ch) < 9 || int(binary.BigEndian.Uint16(ch[3:5]))+5 != len(ch) {
		t.Fatalf("unexpected dummy ClientHello len=%d", len(ch))
	}
	return ch
}
