package reality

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
	xraynet "github.com/xtls/xray-core/common/net"
)

func buildTestClientHello(sni string, offersTLS13 bool, extraExts ...tlsExtension) []byte {
	ch := &parsedClientHello{
		recordVer:    [2]byte{0x03, 0x01},
		legacyVer:    [2]byte{0x03, 0x03},
		cipherSuites: []byte{0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f},
		compression:  []byte{0x00},
		sniExtIdx:    -1,
		echExtIdx:    -1,
		offersTLS13:  offersTLS13,
	}
	_, _ = rand.Read(ch.random[:])
	ch.sessionID = make([]byte, 32)
	_, _ = rand.Read(ch.sessionID)
	if sni != "" {
		ch.extensions = append(ch.extensions, tlsExtension{typ: extServerName, data: encodeSNIExtension(sni)})
	}
	if offersTLS13 {
		ch.extensions = append(ch.extensions, tlsExtension{
			typ:  extSupportedVersions,
			data: []byte{0x04, 0x03, 0x04, 0x03, 0x03},
		})
	} else {
		ch.extensions = append(ch.extensions, tlsExtension{
			typ:  extSupportedVersions,
			data: []byte{0x02, 0x03, 0x03},
		})
	}
	ch.extensions = append(ch.extensions, extraExts...)
	raw, err := ch.serialize()
	if err != nil {
		panic(err)
	}
	return raw
}

func TestMaskUnmaskECHRoundtrip(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := "unit-test-splice-secret-012345"
	coverSNI := "cover.example.com"
	serverNames := map[string]bool{coverSNI: true}
	now := time.Unix(1770000000, 0)

	cases := []struct {
		name   string
		orig   []byte
		target SpliceTarget
	}{
		{
			name:   "domain-sni",
			orig:   buildTestClientHello("www.google.com", true),
			target: SpliceTarget{AddrType: echAtypDomain, Domain: "www.google.com", Port: 443},
		},
		{
			name: "preserve-grease-ech-and-psk",
			orig: buildTestClientHello("api.github.com", true,
				tlsExtension{typ: extECH, data: []byte{0x00, 0x00, 0x01, 0x00, 0x01, 0xaa, 0x00, 0x20, 1, 2, 3, 4}},
				tlsExtension{typ: extPreSharedKey, data: []byte{0x00, 0x02, 0x11, 0x22}},
			),
			target: SpliceTarget{AddrType: echAtypDomain, Domain: "api.github.com", Port: 443},
		},
		{
			name:   "ipv4-no-sni",
			orig:   buildTestClientHello("", true),
			target: SpliceTarget{AddrType: echAtypIPv4, IP: netip.MustParseAddr("1.1.1.1"), Port: 443},
		},
		{
			name:   "ipv6-no-sni",
			orig:   buildTestClientHello("", true, tlsExtension{typ: extECH, data: []byte{9, 8, 7, 6}}),
			target: SpliceTarget{AddrType: echAtypIPv6, IP: netip.MustParseAddr("2606:4700:4700::1111"), Port: 8443},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			masked, err := MaskECHClientHello(tc.orig, priv.PublicKey(), secret, coverSNI, tc.target, now)
			if err != nil {
				t.Fatalf("MaskECHClientHello: %v", err)
			}
			parsedMasked, err := parseClientHello(masked)
			if err != nil {
				t.Fatalf("parse masked: %v", err)
			}
			if parsedMasked.sni != coverSNI {
				t.Fatalf("outer SNI = %q, want %q", parsedMasked.sni, coverSNI)
			}
			if parsedMasked.echExtIdx < 0 {
				t.Fatalf("outer ClientHello missing 0xfe0d ECH extension")
			}

			var replayed bool
			restored, gotTarget, err := UnmaskECHClientHello(masked, priv, secret, serverNames, now, 30*time.Second, func([32]byte) bool {
				if replayed {
					return true
				}
				replayed = true
				return false
			})
			if err != nil {
				t.Fatalf("UnmaskECHClientHello: %v", err)
			}
			if !bytes.Equal(restored, tc.orig) {
				t.Fatalf("restored ClientHello differs from original: got len=%d want len=%d", len(restored), len(tc.orig))
			}
			if gotTarget != tc.target {
				t.Fatalf("target mismatch: got %+v want %+v", gotTarget, tc.target)
			}

			// Replay must be rejected.
			if _, _, err := UnmaskECHClientHello(masked, priv, secret, serverNames, now, 30*time.Second, func([32]byte) bool {
				return true
			}); err == nil {
				t.Fatal("expected replay rejection")
			}
		})
	}
}

func TestUnmaskECHSecurityGuards(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	secret := "good-secret"
	coverSNI := "cover.example.com"
	now := time.Unix(1770000000, 0)
	orig := buildTestClientHello("www.example.com", true)
	target := SpliceTarget{AddrType: echAtypDomain, Domain: "www.example.com", Port: 443}
	masked, err := MaskECHClientHello(orig, priv.PublicKey(), secret, coverSNI, target, now)
	if err != nil {
		t.Fatal(err)
	}

	// Wrong secret
	if _, _, err := UnmaskECHClientHello(masked, priv, "wrong-secret", map[string]bool{coverSNI: true}, now, 30*time.Second, nil); err == nil {
		t.Fatal("expected wrong secret error")
	}
	// Wrong outer SNI
	if _, _, err := UnmaskECHClientHello(masked, priv, secret, map[string]bool{"other.example.com": true}, now, 30*time.Second, nil); err == nil {
		t.Fatal("expected outer SNI rejection")
	}
	// Expired timestamp
	if _, _, err := UnmaskECHClientHello(masked, priv, secret, map[string]bool{coverSNI: true}, now.Add(60*time.Second), 30*time.Second, nil); err == nil {
		t.Fatal("expected timestamp expiry rejection")
	}
	// FakeIP refusal
	if _, err := MaskECHClientHello(orig, priv.PublicKey(), secret, coverSNI, SpliceTarget{AddrType: echAtypIPv4, IP: netip.MustParseAddr("198.18.0.1"), Port: 443}, now); err == nil {
		t.Fatal("expected FakeIP rejection")
	}
	// Port 0 refusal
	if _, err := MaskECHClientHello(orig, priv.PublicKey(), secret, coverSNI, SpliceTarget{AddrType: echAtypDomain, Domain: "www.example.com", Port: 0}, now); err == nil {
		t.Fatal("expected port 0 rejection")
	}
	// TLS 1.2 refusal
	tls12 := buildTestClientHello("www.example.com", false)
	if _, err := MaskECHClientHello(tls12, priv.PublicKey(), secret, coverSNI, target, now); err == nil {
		t.Fatal("expected TLS 1.2 ClientHello rejection")
	}
}

func makeSelfSignedCert(t *testing.T, dnsName string) gotls.Certificate {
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
	return gotls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func startLocalTLSServer(t *testing.T, maxVersion uint16, dnsName string) (stdnet.Listener, uint16) {
	t.Helper()
	cert := makeSelfSignedCert(t, dnsName)
	ln, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tlsLn := gotls.NewListener(ln, &gotls.Config{
		Certificates: []gotls.Certificate{cert},
		MinVersion:   gotls.VersionTLS12,
		MaxVersion:   maxVersion,
		NextProtos:   []string{"http/1.1"},
	})
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn stdnet.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				n, err := conn.Read(buf)
				if err != nil || n == 0 {
					return
				}
				_, _ = conn.Write([]byte("OK:" + string(buf[:n])))
			}(c)
		}
	}()
	t.Cleanup(func() { _ = tlsLn.Close() })
	return ln, uint16(ln.Addr().(*stdnet.TCPAddr).Port)
}

func TestSpliceHandlerPassThroughAndDowngrade(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	secret := "handler-secret-123"
	coverSNI := "cover.example.com"

	handler := NewSpliceHandler(
		&Config{SpliceSecret: secret, SpliceMaxTimeDiff: 30000},
		&goreality.Config{PrivateKey: priv, ServerNames: map[string]bool{coverSNI: true}},
		func(ctx context.Context, dest xraynet.Destination) (io.ReadWriteCloser, error) {
			var d stdnet.Dialer
			return d.DialContext(ctx, "tcp", dest.NetAddr())
		},
	)
	if handler == nil {
		t.Fatal("expected non-nil SpliceHandler")
	}

	// 1. Non-TLS passes exact bytes through.
	c1, s1 := stdnet.Pipe()
	go func() {
		_, _ = c1.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		_ = c1.Close()
	}()
	outConn, handled, err := handler.HandleOrPassThrough(s1)
	if err != nil || handled {
		t.Fatalf("non-TLS should pass through, got handled=%v err=%v", handled, err)
	}
	got, _ := io.ReadAll(outConn)
	_ = outConn.Close()
	if string(got) != "GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("pass-through altered payload: %q", string(got))
	}

	// 2. Real TLS 1.3 target splices end-to-end.
	_, port13 := startLocalTLSServer(t, gotls.VersionTLS13, "origin13.test")
	c2, s2 := stdnet.Pipe()
	done13 := make(chan bool, 1)
	go func() {
		_, h2, err2 := handler.HandleOrPassThrough(s2)
		done13 <- h2 && err2 == nil
	}()
	maskingConn := &clientHelloMaskConn{
		Conn:     c2,
		pub:      priv.PublicKey(),
		secret:   secret,
		coverSNI: coverSNI,
		target:   SpliceTarget{AddrType: echAtypIPv4, IP: netip.MustParseAddr("127.0.0.1"), Port: port13},
	}
	tlsClient := gotls.Client(maskingConn, &gotls.Config{
		ServerName:         "origin13.test",
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
	})
	if err := tlsClient.Handshake(); err != nil {
		t.Fatalf("TLS 1.3 splice handshake failed: %v", err)
	}
	_, _ = tlsClient.Write([]byte("ping"))
	resp := make([]byte, 32)
	n, err := tlsClient.Read(resp)
	if err != nil && n == 0 {
		t.Fatalf("TLS 1.3 read failed: %v", err)
	}
	if string(resp[:n]) != "OK:ping" {
		t.Fatalf("unexpected response %q", string(resp[:n]))
	}
	_ = tlsClient.Close()
	if !<-done13 {
		t.Fatal("expected handler to mark TLS 1.3 connection handled")
	}

	// 3. TLS 1.2-only target aborts splice with 0 downstream bytes & marks non-TLS1.3 cache.
	_, port12 := startLocalTLSServer(t, gotls.VersionTLS12, "origin12.test")
	c3, s3 := stdnet.Pipe()
	done12 := make(chan struct{})
	go func() {
		defer close(done12)
		_, h3, _ := handler.HandleOrPassThrough(s3)
		if !h3 {
			t.Error("expected TLS 1.2 downgrade abort to report handled=true")
		}
	}()
	origCH := buildTestClientHello("origin12.test", true)
	masked12, err := MaskECHClientHello(origCH, priv.PublicKey(), secret, coverSNI,
		SpliceTarget{AddrType: echAtypIPv4, IP: netip.MustParseAddr("127.0.0.1"), Port: port12}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c3.Write(masked12); err != nil {
		t.Fatal(err)
	}
	downstream, err := io.ReadAll(c3)
	_ = c3.Close()
	<-done12
	if err != nil || len(downstream) != 0 {
		t.Fatalf("expected 0 downstream bytes on TLS 1.2 target abort, got %d bytes err=%v", len(downstream), err)
	}
	dest12 := xraynet.TCPDestination(xraynet.ParseAddress("127.0.0.1"), xraynet.Port(port12))
	if !IsNonTLS13Target(dest12) {
		t.Fatal("expected IsNonTLS13Target to be true after TLS 1.2 ServerHello")
	}
	// Sanity check IsTLS13ServerHello against ServerHello record check.
	var hdr [5]byte
	binary.BigEndian.PutUint16(hdr[3:5], 0)
	if IsTLS13ServerHello(hdr[:]) {
		t.Fatal("empty ServerHello must return false")
	}
}

type clientHelloMaskConn struct {
	stdnet.Conn
	pub      *ecdh.PublicKey
	secret   string
	coverSNI string
	target   SpliceTarget
	masked   bool
}

func (c *clientHelloMaskConn) Write(p []byte) (int, error) {
	if !c.masked {
		c.masked = true
		out, err := MaskECHClientHello(p, c.pub, c.secret, c.coverSNI, c.target, time.Now())
		if err != nil {
			return 0, err
		}
		if _, err := writeAll(c.Conn, out); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	return c.Conn.Write(p)
}
