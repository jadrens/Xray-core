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
	"github.com/xtls/xray-core/common/buf"
	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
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
			name:   "ipv6-no-sni-with-leading-grease-and-padding",
			orig:   buildTestClientHello("", true, tlsExtension{typ: 0x2a2a, data: []byte{}}, tlsExtension{typ: extPadding, data: make([]byte, 16)}),
			target: SpliceTarget{AddrType: echAtypIPv6, IP: netip.MustParseAddr("2606:4700:4700::1111"), Port: 8443},
		},
	}

	seenCfgIDs := make(map[byte]bool)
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
			echData := parsedMasked.extensions[parsedMasked.echExtIdx].data
			if binary.BigEndian.Uint16(echData[3:5]) != echAEADAES128GCM {
				t.Fatalf("aead_id = 0x%04x, want 0x0001 (AES-128-GCM)", binary.BigEndian.Uint16(echData[3:5]))
			}
			payloadLen := int(binary.BigEndian.Uint16(echData[40:42]))
			if payloadLen < 144 || (payloadLen-16)%32 != 0 {
				t.Fatalf("payloadLen = %d violates RFC 9849 32B bucket >=144", payloadLen)
			}
			seenCfgIDs[echData[5]] = true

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

			// Tampering outer ClientHello outside ECH extension must fail full-AAD check.
			tampered := append([]byte(nil), masked...)
			tampered[45] ^= 0xff // inside random / cipher suites
			if _, _, err := UnmaskECHClientHello(tampered, priv, secret, serverNames, now, 30*time.Second, nil); err == nil {
				t.Fatal("expected full-ClientHello AAD tamper rejection")
			}

			// Replay must be rejected.
			if _, _, err := UnmaskECHClientHello(masked, priv, secret, serverNames, now, 30*time.Second, func([32]byte) bool {
				return true
			}); err == nil {
				t.Fatal("expected replay rejection")
			}
		})
	}
	if len(seenCfgIDs) == 0 {
		t.Fatal("expected cfgID tracking")
	}
}

func TestClassifyServerHelloAndHRR(t *testing.T) {
	buildSH := func(random [32]byte, tls13 bool) []byte {
		sh := make([]byte, 0, 64)
		sh = append(sh, 0x03, 0x03) // legacy version
		sh = append(sh, random[:]...)
		sh = append(sh, 0x00)       // session_id_len=0
		sh = append(sh, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
		sh = append(sh, 0x00)       // compression=0
		if tls13 {
			sh = append(sh, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
		} else {
			sh = append(sh, 0x00, 0x00)
		}
		hsLen := len(sh)
		recLen := 4 + hsLen
		rec := make([]byte, 5+recLen)
		rec[0] = 0x16
		rec[1] = 0x03
		rec[2] = 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(recLen))
		rec[5] = 0x02
		rec[6] = byte(hsLen >> 16)
		rec[7] = byte(hsLen >> 8)
		rec[8] = byte(hsLen)
		copy(rec[9:], sh)
		return rec
	}

	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	tls13SH := buildSH(rnd, true)
	if !IsTLS13ServerHello(tls13SH) || IsTLS13HelloRetryRequest(tls13SH) {
		t.Fatal("genuine TLS 1.3 ServerHello misclassified")
	}

	hrr := buildSH(hrrMagicRandom, true)
	if IsTLS13ServerHello(hrr) {
		t.Fatal("HRR MUST NOT pass IsTLS13ServerHello (plaintext SNI leak!)")
	}
	if !IsTLS13HelloRetryRequest(hrr) {
		t.Fatal("HRR not detected by IsTLS13HelloRetryRequest")
	}

	tls12SH := buildSH(rnd, false)
	if classifyServerHello(tls12SH) != shNonTLS13 {
		t.Fatal("TLS 1.2 ServerHello should classify as shNonTLS13")
	}
	alert := []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}
	if classifyServerHello(alert) != shNonTLS13 {
		t.Fatal("TLS Alert should classify as shNonTLS13")
	}
	if classifyServerHello(tls13SH[:len(tls13SH)-3]) != shIncomplete {
		t.Fatal("truncated TLS 1.3 ServerHello should classify as shIncomplete")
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
	// 2001:2::/48 FakeIP refusal
	if _, err := MaskECHClientHello(orig, priv.PublicKey(), secret, coverSNI, SpliceTarget{AddrType: echAtypIPv6, IP: netip.MustParseAddr("2001:2::5"), Port: 443}, now); err == nil {
		t.Fatal("expected 2001:2::/48 FakeIP rejection")
	}
	if _, err := SpliceTargetFromDestination(xraynet.TCPDestination(xraynet.ParseAddress("2001:2::5"), 443)); err == nil {
		t.Fatal("expected SpliceTargetFromDestination to reject 2001:2::5")
	}
	// TLS 1.2 refusal
	tls12 := buildTestClientHello("www.example.com", false)
	if _, err := MaskECHClientHello(tls12, priv.PublicKey(), secret, coverSNI, target, now); err == nil {
		t.Fatal("expected TLS 1.2 ClientHello rejection")
	}
}

func TestInspectClientFirstWriteAndEnableFlag(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	disabled := NewSpliceHandler(
		&Config{EnableEchSplice: false, SpliceSecret: "valid-secret-123"},
		&goreality.Config{PrivateKey: priv, ServerNames: map[string]bool{"cover.example.com": true}},
		func(ctx context.Context, dest xraynet.Destination) (io.ReadWriteCloser, error) { return nil, nil },
	)
	if disabled != nil {
		t.Fatal("expected nil SpliceHandler when EnableEchSplice is false")
	}

	ch13 := buildTestClientHello("www.example.com", true)
	if v, n, err := InspectClientFirstWrite(ch13); err != nil || v != FirstWriteTLS13 || n != len(ch13) {
		t.Fatalf("TLS13 verdict=%v len=%d err=%v", v, n, err)
	}
	chPSK := buildTestClientHello("www.example.com", true, tlsExtension{typ: extPreSharedKey, data: []byte{0, 2, 1, 2}})
	if v, _, err := InspectClientFirstWrite(chPSK); err != nil || v != FirstWriteBypassTLS13 {
		t.Fatalf("PSK verdict=%v err=%v", v, err)
	}
	chED := buildTestClientHello("www.example.com", true, tlsExtension{typ: extEarlyData, data: nil})
	if v, _, err := InspectClientFirstWrite(chED); err != nil || v != FirstWriteBypassTLS13 {
		t.Fatalf("early_data verdict=%v err=%v", v, err)
	}
	ch12 := buildTestClientHello("www.example.com", false)
	if v, _, err := InspectClientFirstWrite(ch12); err != nil || v != FirstWriteTLSNon13 {
		t.Fatalf("TLS12 verdict=%v err=%v", v, err)
	}
	if v, _, err := InspectClientFirstWrite([]byte("GET / HTTP/1.1\r\n\r\n")); err != nil || v != FirstWriteNonTLS {
		t.Fatalf("HTTP verdict=%v err=%v", v, err)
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
		&Config{EnableEchSplice: true, SpliceSecret: secret, SpliceMaxTimeDiff: 30000},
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

	// 4. HRR-sending target must abort splice WITHOUT polluting non-TLS1.3 cache.
	hrrLn, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = hrrLn.Close() })
	hrrPort := uint16(hrrLn.Addr().(*stdnet.TCPAddr).Port)
	go func() {
		c, aErr := hrrLn.Accept()
		if aErr != nil {
			return
		}
		defer c.Close()
		tmp := make([]byte, 2048)
		_, _ = c.Read(tmp)
		sh := make([]byte, 0, 50)
		sh = append(sh, 0x03, 0x03)
		sh = append(sh, hrrMagicRandom[:]...)
		sh = append(sh, 0x00, 0x13, 0x01, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
		rec := make([]byte, 5+4+len(sh))
		rec[0], rec[1], rec[2] = 0x16, 0x03, 0x03
		binary.BigEndian.PutUint16(rec[3:5], uint16(4+len(sh)))
		rec[5] = 0x02
		rec[6], rec[7], rec[8] = byte(len(sh)>>16), byte(len(sh)>>8), byte(len(sh))
		copy(rec[9:], sh)
		_, _ = c.Write(rec)
	}()

	c4, s4 := stdnet.Pipe()
	doneHRR := make(chan struct{})
	go func() {
		defer close(doneHRR)
		_, h4, _ := handler.HandleOrPassThrough(s4)
		if !h4 {
			t.Error("expected HRR abort to report handled=true")
		}
	}()
	maskedHRR, err := MaskECHClientHello(buildTestClientHello("hrr.test", true), priv.PublicKey(), secret, coverSNI,
		SpliceTarget{AddrType: echAtypIPv4, IP: netip.MustParseAddr("127.0.0.1"), Port: hrrPort}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c4.Write(maskedHRR)
	downstreamHRR, err := io.ReadAll(c4)
	_ = c4.Close()
	<-doneHRR
	if err != nil || len(downstreamHRR) != 0 {
		t.Fatalf("expected 0 downstream bytes on HRR abort, got %d err=%v", len(downstreamHRR), err)
	}
	destHRR := xraynet.TCPDestination(xraynet.ParseAddress("127.0.0.1"), xraynet.Port(hrrPort))
	if IsNonTLS13Target(destHRR) {
		t.Fatal("HRR target MUST NOT be marked as non-TLS1.3")
	}

	// 5. SpliceHandlerWithDispatcher verifies DispatchLink + CanSpliceCopy flip on ServerHello.
	var canSpliceAtEnd int
	dispHandler := NewSpliceHandlerWithDispatcher(
		&Config{EnableEchSplice: true, SpliceSecret: secret, SpliceMaxTimeDiff: 30000},
		&goreality.Config{PrivateKey: priv, ServerNames: map[string]bool{coverSNI: true}},
		func(dest xraynet.Destination, rawConn xraynet.Conn, makeLink func(xraynet.Conn, context.CancelFunc) (*session.Inbound, *transport.Link, func())) error {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			inbound, link, cleanup := makeLink(rawConn, cancel)
			defer cleanup()
			var d stdnet.Dialer
			targetConn, dErr := d.DialContext(ctx, "tcp", dest.NetAddr())
			if dErr != nil {
				return dErr
			}
			defer targetConn.Close()
			t1 := func() error {
				return buf.Copy(link.Reader, buf.NewWriter(targetConn))
			}
			t2 := func() error {
				defer func() { _ = targetConn.Close() }()
				return buf.Copy(buf.NewReader(targetConn), link.Writer)
			}
			err1 := make(chan error, 1)
			go func() { err1 <- t1() }()
			err2 := t2()
			<-err1
			canSpliceAtEnd = inbound.CanSpliceCopy
			return err2
		},
	)
	c5, s5 := stdnet.Pipe()
	doneDisp := make(chan bool, 1)
	go func() {
		_, h5, err5 := dispHandler.HandleOrPassThrough(s5)
		doneDisp <- h5 && err5 == nil
	}()
	maskingConn5 := &clientHelloMaskConn{
		Conn:     c5,
		pub:      priv.PublicKey(),
		secret:   secret,
		coverSNI: coverSNI,
		target:   SpliceTarget{AddrType: echAtypIPv4, IP: netip.MustParseAddr("127.0.0.1"), Port: port13},
	}
	tlsClient5 := gotls.Client(maskingConn5, &gotls.Config{
		ServerName:         "origin13.test",
		InsecureSkipVerify: true,
		MinVersion:         gotls.VersionTLS13,
	})
	if err := tlsClient5.Handshake(); err != nil {
		t.Fatalf("dispatcher TLS 1.3 handshake failed: %v", err)
	}
	_, _ = tlsClient5.Write([]byte("disp-ping"))
	resp5 := make([]byte, 32)
	n5, _ := tlsClient5.Read(resp5)
	if string(resp5[:n5]) != "OK:disp-ping" {
		t.Fatalf("unexpected dispatcher response %q", string(resp5[:n5]))
	}
	_ = tlsClient5.Close()
	if !<-doneDisp {
		t.Fatal("expected dispatcher handler to succeed")
	}
	if canSpliceAtEnd != 1 {
		t.Fatalf("expected inbound.CanSpliceCopy == 1 after TLS 1.3 ServerHello, got %d", canSpliceAtEnd)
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
