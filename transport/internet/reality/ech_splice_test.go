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
	"errors"
	"fmt"
	"io"
	"math/big"
	stdnet "net"
	"net/netip"
	"sync"
	"testing"
	"time"

	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	xraynet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func buildTestClientHello(sni string, offersTLS13 bool, extraExts ...tlsExtension) []byte {
	ch := &parsedClientHello{
		recordVer:    [2]byte{0x03, 0x01},
		legacyVer:    [2]byte{0x03, 0x03},
		cipherSuites: []byte{0x13, 0x01, 0x13, 0x02, 0xc0, 0x2b, 0xc0, 0x2f},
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
	ch.extensions = append(ch.extensions,
		tlsExtension{typ: 0x000a, data: []byte{0x00, 0x02, 0x00, 0x17}}, // secp256r1
		tlsExtension{typ: 0x000d, data: []byte{0x00, 0x04, 0x04, 0x03, 0x08, 0x04}},
	)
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
	testUUID := [16]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x41, 0x22, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8, 0xe9, 0xfa}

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
			name:   "domain-sni-mismatch-and-non443-port",
			orig:   buildTestClientHello("Inner.Example.COM", true),
			target: SpliceTarget{AddrType: echAtypDomain, Domain: "inner.example.com", Port: 8443},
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
			masked, err := MaskECHClientHello(tc.orig, priv.PublicKey(), secret, coverSNI, tc.target, testUUID, now)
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
			restored, gotTarget, gotShortID, err := UnmaskECHClientHello(masked, priv, secret, serverNames, now, 30*time.Second, func([32]byte) bool {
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
			wantShortID := DeriveECHUserShortID(testUUID)
			if gotShortID != wantShortID {
				t.Fatalf("shortID mismatch: got 0x%04x want 0x%04x", gotShortID, wantShortID)
			}

			// Tampering outer ClientHello outside ECH extension must fail full-AAD check.
			tampered := append([]byte(nil), masked...)
			tampered[45] ^= 0xff // inside random / cipher suites
			if _, _, _, err := UnmaskECHClientHello(tampered, priv, secret, serverNames, now, 30*time.Second, nil); err == nil {
				t.Fatal("expected full-ClientHello AAD tamper rejection")
			}

			// Replay must be rejected.
			if _, _, _, err := UnmaskECHClientHello(masked, priv, secret, serverNames, now, 30*time.Second, func([32]byte) bool {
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
	if classifyServerHello(alert) != shAlert {
		t.Fatal("TLS Alert should classify as shAlert")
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
	var testUUID [16]byte
	masked, err := MaskECHClientHello(orig, priv.PublicKey(), secret, coverSNI, target, testUUID, now)
	if err != nil {
		t.Fatal(err)
	}

	// Wrong secret
	if _, _, _, err := UnmaskECHClientHello(masked, priv, "wrong-secret", map[string]bool{coverSNI: true}, now, 30*time.Second, nil); err == nil {
		t.Fatal("expected wrong secret error")
	}
	// Wrong outer SNI
	if _, _, _, err := UnmaskECHClientHello(masked, priv, secret, map[string]bool{"other.example.com": true}, now, 30*time.Second, nil); err == nil {
		t.Fatal("expected outer SNI rejection")
	}
	// Expired timestamp
	if _, _, _, err := UnmaskECHClientHello(masked, priv, secret, map[string]bool{coverSNI: true}, now.Add(60*time.Second), 30*time.Second, nil); err == nil {
		t.Fatal("expected timestamp expiry rejection")
	}
	// FakeIP refusal
	if _, err := MaskECHClientHello(orig, priv.PublicKey(), secret, coverSNI, SpliceTarget{AddrType: echAtypIPv4, IP: netip.MustParseAddr("198.18.0.1"), Port: 443}, testUUID, now); err == nil {
		t.Fatal("expected FakeIP rejection")
	}
	// Port 0 refusal
	if _, err := MaskECHClientHello(orig, priv.PublicKey(), secret, coverSNI, SpliceTarget{AddrType: echAtypDomain, Domain: "www.example.com", Port: 0}, testUUID, now); err == nil {
		t.Fatal("expected port 0 rejection")
	}
	// 2001:2::/48 FakeIP refusal
	if _, err := MaskECHClientHello(orig, priv.PublicKey(), secret, coverSNI, SpliceTarget{AddrType: echAtypIPv6, IP: netip.MustParseAddr("2001:2::5"), Port: 443}, testUUID, now); err == nil {
		t.Fatal("expected 2001:2::/48 FakeIP rejection")
	}
	if _, err := SpliceTargetFromDestination(xraynet.TCPDestination(xraynet.ParseAddress("2001:2::5"), 443)); err == nil {
		t.Fatal("expected SpliceTargetFromDestination to reject 2001:2::5")
	}
	// TLS 1.2 refusal
	tls12 := buildTestClientHello("www.example.com", false)
	if _, err := MaskECHClientHello(tls12, priv.PublicKey(), secret, coverSNI, target, testUUID, now); err == nil {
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
		SpliceTarget{AddrType: echAtypIPv4, IP: netip.MustParseAddr("127.0.0.1"), Port: port12}, [16]byte{}, time.Now())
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
		SpliceTarget{AddrType: echAtypIPv4, IP: netip.MustParseAddr("127.0.0.1"), Port: hrrPort}, [16]byte{}, time.Now())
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

	// 5. SpliceHandlerWithDispatcher verifies DispatchLink + userShortID propagation + CanSpliceCopy flip on ServerHello.
	var canSpliceAtEnd int
	var gotDispatchShortID uint16
	wantDispatchUUID := [16]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	wantDispatchShortID := DeriveECHUserShortID(wantDispatchUUID)
	dispHandler := NewSpliceHandlerWithDispatcher(
		&Config{EnableEchSplice: true, SpliceSecret: secret, SpliceMaxTimeDiff: 30000},
		&goreality.Config{PrivateKey: priv, ServerNames: map[string]bool{coverSNI: true}},
		func(dest xraynet.Destination, userShortID uint16, rawConn xraynet.Conn, makeLink func(xraynet.Conn, context.CancelFunc) (*session.Inbound, *transport.Link, func())) error {
			gotDispatchShortID = userShortID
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
		userUUID: wantDispatchUUID,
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
	if gotDispatchShortID != wantDispatchShortID {
		t.Fatalf("dispatcher received shortID=0x%04x want 0x%04x", gotDispatchShortID, wantDispatchShortID)
	}
}

type clientHelloMaskConn struct {
	stdnet.Conn
	pub      *ecdh.PublicKey
	secret   string
	coverSNI string
	target   SpliceTarget
	userUUID [16]byte
	masked   bool
}

func (c *clientHelloMaskConn) Write(p []byte) (int, error) {
	if !c.masked {
		c.masked = true
		out, err := MaskECHClientHello(p, c.pub, c.secret, c.coverSNI, c.target, c.userUUID, time.Now())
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

func makeRawServerHello(rnd [32]byte, tls13 bool, padExts int) []byte {
	sh := make([]byte, 0, 64+padExts)
	sh = append(sh, 0x03, 0x03)
	sh = append(sh, rnd[:]...)
	sh = append(sh, 0x00, 0x13, 0x01, 0x00)
	var exts []byte
	if tls13 {
		exts = append(exts, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04)
	}
	if padExts > 0 {
		exts = append(exts, 0x00, 0x15, byte(padExts>>8), byte(padExts))
		exts = append(exts, make([]byte, padExts)...)
	}
	sh = append(sh, byte(len(exts)>>8), byte(len(exts)))
	sh = append(sh, exts...)

	hs := make([]byte, 4+len(sh))
	hs[0] = 0x02
	hs[1], hs[2], hs[3] = byte(len(sh)>>16), byte(len(sh)>>8), byte(len(sh))
	copy(hs[4:], sh)
	return hs
}

func wrapTLSRecord(typ byte, payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0], rec[1], rec[2] = typ, 0x03, 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)
	return rec
}

func TestECHSpliceSecurityAndValidationEdgeCases(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := "edge-case-secret-012345"
	now := time.Unix(1770000000, 0)
	ch := buildTestClientHello("www.example.com", true)

	badTargets := []SpliceTarget{
		{AddrType: echAtypDomain, Domain: "v1.mux.cool", Port: 443},
		{AddrType: echAtypDomain, Domain: "V1.MUX.COOL.", Port: 443},
		{AddrType: echAtypDomain, Domain: "v1.rvs.cool", Port: 443},
		{AddrType: echAtypDomain, Domain: "::ffff:198.18.0.1", Port: 443},
		{AddrType: echAtypDomain, Domain: "fc00::1%eth0", Port: 443},
		{AddrType: echAtypDomain, Domain: "[fc00::1]", Port: 443},
		{AddrType: echAtypIPv6, IP: netip.MustParseAddr("::ffff:198.18.0.1"), Port: 443},
		{AddrType: echAtypIPv6, IP: netip.MustParseAddr("fe80::1%eth0"), Port: 443},
		{AddrType: echAtypIPv6, IP: netip.MustParseAddr("2001:2::1"), Port: 443},
	}
	for _, tgt := range badTargets {
		if err := validateTargetHost(tgt); err == nil {
			t.Fatalf("expected validateTargetHost to reject %+v", tgt)
		}
		if _, err := MaskECHClientHello(ch, priv.PublicKey(), secret, "cover.example.com", tgt, [16]byte{}, now); err == nil {
			t.Fatalf("expected MaskECHClientHello to reject target %+v", tgt)
		}
	}

	// Reject IP literal or invalid characters in coverSNI.
	for _, badCover := range []string{"", "1.1.1.1", "2606:4700::1", "cover.test/path", "bad[1].test"} {
		if _, err := MaskECHClientHello(ch, priv.PublicKey(), secret, badCover, SpliceTarget{AddrType: echAtypDomain, Domain: "www.example.com", Port: 443}, [16]byte{}, now); err == nil {
			t.Fatalf("expected MaskECHClientHello to reject coverSNI %q", badCover)
		}
	}

	// Reject duplicate extECH and empty SNI extension.
	dupECH := buildTestClientHello("www.example.com", true,
		tlsExtension{typ: extECH, data: []byte{1, 2, 3, 4}},
		tlsExtension{typ: extECH, data: []byte{5, 6, 7, 8}},
	)
	if _, err := parseClientHello(dupECH); err == nil {
		t.Fatal("expected parseClientHello to reject duplicate extECH")
	}
	emptySNI := buildTestClientHello("", true, tlsExtension{typ: extServerName, data: []byte{0x00, 0x00}})
	if _, err := parseClientHello(emptySNI); err == nil {
		t.Fatal("expected parseClientHello to reject empty SNI list")
	}

	// Exact 16384 record boundary in serializeWithECHOffset.
	maxBodyCH := &parsedClientHello{
		recordVer:    [2]byte{0x03, 0x01},
		legacyVer:    [2]byte{0x03, 0x03},
		cipherSuites: []byte{0x13, 0x01},
		compression:  []byte{0x00},
		sniExtIdx:    -1,
		echExtIdx:    -1,
		offersTLS13:  true,
	}
	baseRaw, err := maxBodyCH.serialize()
	if err != nil {
		t.Fatal(err)
	}
	baseBodyLen := len(baseRaw) - 9
	padNeeded := (16384 - 4) - (baseBodyLen + 4)
	maxBodyCH.extensions = []tlsExtension{{typ: extPadding, data: make([]byte, padNeeded)}}
	exactRaw, err := maxBodyCH.serialize()
	if err != nil || len(exactRaw) != 5+16384 {
		t.Fatalf("expected exact 16384 record boundary to succeed, len=%d err=%v", len(exactRaw), err)
	}
	maxBodyCH.extensions[0].data = make([]byte, padNeeded+1)
	if _, err := maxBodyCH.serialize(); err == nil {
		t.Fatal("expected 16385 record length to fail serializeWithECHOffset")
	}
}

func TestClassifyServerHelloFragmentedLargeAndAlert(t *testing.T) {
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])

	// >4KB TLS 1.3 ServerHello fragmented across 3 TLS 0x16 records.
	hs := makeRawServerHello(rnd, true, 5000)
	r1 := wrapTLSRecord(0x16, hs[:17])
	r2 := wrapTLSRecord(0x16, hs[17:2600])
	r3 := wrapTLSRecord(0x16, hs[2600:])

	if got := ClassifyServerHello(r1); got != SHIncomplete {
		t.Fatalf("after 1st fragment want SHIncomplete, got %d", got)
	}
	part := append(append([]byte{}, r1...), r2...)
	if got := ClassifyServerHello(part); got != SHIncomplete {
		t.Fatalf("after 2nd fragment want SHIncomplete, got %d", got)
	}
	full := append(part, r3...)
	if got := ClassifyServerHello(full); got != SHTLS13 {
		t.Fatalf("after 3rd fragment want SHTLS13, got %d", got)
	}

	// TLS Alert record must classify as SHAlert and NOT poison nonTLS13 cache.
	alertRec := wrapTLSRecord(0x15, []byte{0x02, 40})
	if got := ClassifyServerHello(alertRec); got != SHAlert {
		t.Fatalf("alert record want SHAlert, got %d", got)
	}
	if !stringsContainsOnlyAlertCheck(t, alertRec) {
		t.Fatal("expected IsTLS13ServerHello false on alert")
	}
}

func stringsContainsOnlyAlertCheck(t *testing.T, alertRec []byte) bool {
	t.Helper()
	return !IsTLS13ServerHello(alertRec) && !IsTLS13HelloRetryRequest(alertRec)
}

func TestHandleOrPassThroughTimeoutSkewAndReplayFull(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	secret := "timeout-skew-secret-01"
	coverSNI := "Cover.Example.COM."
	h := NewSpliceHandler(
		&Config{EnableEchSplice: true, SpliceSecret: secret, SpliceMaxTimeDiff: 5000},
		&goreality.Config{PrivateKey: priv, ServerNames: map[string]bool{"cover.example.com": true}},
		func(ctx context.Context, dest xraynet.Destination) (io.ReadWriteCloser, error) {
			return nil, io.EOF
		},
	)

	// 1. Case-insensitive SNI match check via UnmaskECHClientHello.
	ch := buildTestClientHello("www.google.com", true)
	masked, err := MaskECHClientHello(ch, priv.PublicKey(), secret, coverSNI, SpliceTarget{AddrType: echAtypDomain, Domain: "www.google.com", Port: 443}, [16]byte{}, time.Now())
	if err != nil {
		t.Fatalf("MaskECHClientHello: %v", err)
	}
	if _, _, _, err := UnmaskECHClientHello(masked, priv, secret, h.serverNames, time.Now(), 60*time.Second, nil); err != nil {
		t.Fatalf("expected case-insensitive serverNames match, got %v", err)
	}

	// 2. Authenticated client out-of-skew must abort with 0 bytes (handled=true, err=nil), NOT passThrough to cover site.
	skewedCH, err := MaskECHClientHello(ch, priv.PublicKey(), secret, "cover.example.com", SpliceTarget{AddrType: echAtypDomain, Domain: "www.google.com", Port: 443}, [16]byte{}, time.Now().Add(-5*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	cSkew, sSkew := stdnet.Pipe()
	go func() {
		_, _ = writeAll(cSkew, skewedCH)
		buf := make([]byte, 16)
		_, _ = cSkew.Read(buf)
		_ = cSkew.Close()
	}()
	outConn, handled, herr := h.HandleOrPassThrough(sSkew)
	if herr != nil || !handled || outConn != nil {
		t.Fatalf("expected authenticated timestamp skew to abort 0B (handled=true, err=nil), got outConn=%v handled=%v err=%v", outConn != nil, handled, herr)
	}

	// 3. Idle connection timing out after probeClientHelloTimeout must passThrough as PrefixConn (NOT close!).
	cIdle, sIdle := stdnet.Pipe()
	defer cIdle.Close()
	go func() {
		_, _ = cIdle.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01})
	}()
	start := time.Now()
	outIdle, handledIdle, errIdle := h.HandleOrPassThrough(sIdle)
	if errIdle != nil || handledIdle || outIdle == nil {
		t.Fatalf("expected idle/truncated probe to passThrough on timeout, got handled=%v err=%v out=%v (elapsed=%v)", handledIdle, errIdle, outIdle != nil, time.Since(start))
	}
	peeked := make([]byte, 6)
	if _, rErr := io.ReadFull(outIdle, peeked); rErr != nil {
		t.Fatalf("PrefixConn read failed: %v", rErr)
	}
	if !bytes.Equal(peeked, []byte{0x16, 0x03, 0x01, 0x00, 0x20, 0x01}) {
		t.Fatalf("unexpected PrefixConn bytes: %x", peeked)
	}
	_ = outIdle.Close()
}

type fakeCWConn struct {
	stdnet.Conn
	cwCalled bool
}

func (f *fakeCWConn) CloseWrite() error {
	f.cwCalled = true
	return nil
}

func TestPrefixConnCloseWriteAndGateClose(t *testing.T) {
	c1, c2 := stdnet.Pipe()
	defer c2.Close()
	inner := &fakeCWConn{Conn: c1}
	statWrapped := &stat.CounterConnection{Connection: inner}
	pc := newPrefixConn(statWrapped, []byte{1, 2, 3}).(*PrefixConn)
	if err := pc.CloseWrite(); err != nil {
		t.Fatalf("PrefixConn.CloseWrite: %v", err)
	}
	if !inner.cwCalled {
		t.Fatal("expected PrefixConn.CloseWrite to unwrap CounterConnection and call inner CloseWrite()")
	}

	// spliceGateWriter.Close before confirmation cancels context and closes clientConn.
	g1, g2 := stdnet.Pipe()
	defer g2.Close()
	var canceled atomicSliceCancel
	inbound := &session.Inbound{CanSpliceCopy: 2}
	dest := xraynet.TCPDestination(xraynet.DomainAddress("example.com"), 443)
	gate := newSpliceGateWriter(g1, inbound, dest, func() { canceled.set() }, nil, nil)
	_ = gate.Close()
	if !canceled.get() {
		t.Fatal("expected unconfirmed spliceGateWriter.Close() to cancel context")
	}
	buf := make([]byte, 1)
	if _, err := g2.Read(buf); err == nil {
		t.Fatal("expected g1 to be closed on unconfirmed gate.Close()")
	}
}

type atomicSliceCancel struct {
	mu sync.Mutex
	v  bool
}

func (a *atomicSliceCancel) set() {
	a.mu.Lock()
	a.v = true
	a.mu.Unlock()
}

func (a *atomicSliceCancel) get() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.v
}

func TestHasECHExtensionZeroAlloc(t *testing.T) {
	noECH := buildTestClientHello("www.example.com", true)
	if hasECHExtension(noECH) {
		t.Fatal("expected hasECHExtension=false for normal ClientHello")
	}
	withECH := buildTestClientHello("cover.example.com", true, tlsExtension{typ: extECH, data: make([]byte, 64)})
	if !hasECHExtension(withECH) {
		t.Fatal("expected hasECHExtension=true when extECH present")
	}
	if allocs := testing.AllocsPerRun(50, func() {
		if hasECHExtension(noECH) {
			t.Fatal("unexpected true")
		}
		if !hasECHExtension(withECH) {
			t.Fatal("unexpected false")
		}
	}); allocs != 0 {
		t.Fatalf("expected 0 allocs in hasECHExtension, got %v", allocs)
	}
}

func BenchmarkXrayHasECHExtension(b *testing.B) {
	noECH := buildTestClientHello("www.example.com", true)
	b.ReportAllocs()
	for b.Loop() {
		if hasECHExtension(noECH) {
			b.Fatal("unexpected")
		}
	}
}

func BenchmarkXrayMaskUnmaskECHClientHello(b *testing.B) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	serverPub := priv.PublicKey()
	serverPubBytes := serverPub.Bytes()
	secret := "bench-secret-0123456789abcdef"
	salt := deriveECHSalt(secret)
	rawCH := buildTestClientHello("origin.example.com", true)
	target := SpliceTarget{AddrType: echAtypDomain, Domain: "origin.example.com", Port: 443}
	allowedSNIs := map[string]bool{"cover.example.com": true}
	now := time.Now()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		ch, err := parseClientHello(rawCH)
		if err != nil {
			b.Fatal(err)
		}
		masked, err := MaskECHClientHelloParsed(ch, serverPub, serverPubBytes, salt, "cover.example.com", target, [16]byte{}, now)
		if err != nil {
			b.Fatal(err)
		}
		if _, _, _, err := unmaskECHClientHelloWithKeys(masked, priv, serverPubBytes, salt[:], allowedSNIs, now, time.Minute, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func buildTestClientHelloWithParams(sni string, cipherSuite, keyShareGroup uint16) []byte {
	var body []byte
	var rnd [32]byte
	_, _ = rand.Read(rnd[:])
	body = append(body, 0x03, 0x03)
	body = append(body, rnd[:]...)
	body = append(body, 32)
	body = append(body, rnd[:]...) // 32B session_id
	body = binary.BigEndian.AppendUint16(body, 2)
	body = binary.BigEndian.AppendUint16(body, cipherSuite)
	body = append(body, 1, 0)

	var exts []byte
	// SNI
	sniData := encodeSNIExtension(sni)
	exts = binary.BigEndian.AppendUint16(exts, extServerName)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniData)))
	exts = append(exts, sniData...)
	// supported_versions TLS 1.3
	sv := []byte{2, 0x03, 0x04}
	exts = binary.BigEndian.AppendUint16(exts, extSupportedVersions)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sv)))
	exts = append(exts, sv...)
	// key_share
	kLen := 32
	if keyShareGroup == tlsGroupX25519MLKEM768 {
		kLen = mlkem768CiphertextBytes + 32
	}
	var ks []byte
	ks = binary.BigEndian.AppendUint16(ks, uint16(2+2+kLen))
	ks = binary.BigEndian.AppendUint16(ks, keyShareGroup)
	ks = binary.BigEndian.AppendUint16(ks, uint16(kLen))
	ks = append(ks, make([]byte, kLen)...)
	exts = binary.BigEndian.AppendUint16(exts, tlsExtKeyShare)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(ks)))
	exts = append(exts, ks...)

	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)
	return wrapTLSRecord(0x16, hs)
}

func TestInPlaceREALITYTLS13HandshakeAndChecks(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverPub := priv.PublicKey()
	serverPubBytes := serverPub.Bytes()
	secret := "in-place-reality-test-secret"
	salt := deriveECHSalt(secret)
	allowedSNIs := map[string]bool{"cover.example.com": true}
	target := SpliceTarget{AddrType: echAtypDomain, Domain: "tls12.example.com", Port: 443}

	cases := []struct {
		name  string
		suite uint16
		group uint16
	}{
		{"AES128-X25519", tlsCipherAES128GCM, tlsGroupX25519},
		{"AES256-X25519", tlsCipherAES256GCM, tlsGroupX25519},
		{"ChaCha20-X25519MLKEM768", tlsCipherChaCha20Poly1305, tlsGroupX25519MLKEM768},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origCH := buildTestClientHelloWithParams("tls12.example.com", tc.suite, tc.group)
			ch, err := parseClientHello(origCH)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			sess, err := MaskECHClientHelloSession(ch, serverPub, serverPubBytes, salt, "cover.example.com", target, [16]byte{}, now)
			if err != nil {
				t.Fatal(err)
			}
			_, _, _, echCtx, err := unmaskECHClientHelloWithContext(sess.MaskedCH, priv, serverPubBytes, salt[:], allowedSNIs, now, time.Minute, nil)
			if err != nil {
				t.Fatalf("unmaskECHClientHelloWithContext: %v", err)
			}
			if echCtx == nil || !echCtx.clientSupportsInPlace {
				t.Fatal("expected clientSupportsInPlace=true")
			}
			tTag, _, _, dErr := DeriveInPlaceUpgradeMaterial(sess.SharedECH, sess.Salt[:], sess.MaskedCH[5:])
			if dErr != nil || tTag != sess.UpgradeTag {
				t.Fatalf("client UpgradeTag derivation mismatch: dErr=%v", dErr)
			}

			ln, err := stdnet.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()

			cConn, err := stdnet.Dial("tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer cConn.Close()
			sConn, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer sConn.Close()

			srvErrCh := make(chan error, 1)
			go func() {
				tlsSrv, sErr := UpgradeServerInPlaceREALITY(sConn, echCtx)
				if sErr != nil {
					srvErrCh <- sErr
					return
				}
				// 0.5-RTT write immediately after ServerHello..ServerFinished flight!
				if _, sErr = tlsSrv.Write([]byte("0.5rtt-tls12-sh")); sErr != nil {
					srvErrCh <- sErr
					return
				}
				if sErr = tlsSrv.ReadClientFinished(3 * time.Second); sErr != nil {
					srvErrCh <- sErr
					return
				}
				buf := make([]byte, 64)
				n, rErr := tlsSrv.Read(buf)
				if rErr != nil {
					srvErrCh <- rErr
					return
				}
				if string(buf[:n]) != "client-key-exchange" {
					srvErrCh <- fmt.Errorf("unexpected client msg: %q", string(buf[:n]))
					return
				}
				if _, wErr := tlsSrv.Write([]byte("srv-app-reply")); wErr != nil {
					srvErrCh <- wErr
					return
				}
				_ = tlsSrv.CloseWrite()
				srvErrCh <- nil
			}()

			shBytes, kind, rErr := ReadSpliceServerHello(cConn, 3*time.Second)
			if rErr != nil || kind != SHTLS13 {
				t.Fatalf("ReadSpliceServerHello: kind=%d err=%v", kind, rErr)
			}
			matched, shRecLen := MatchInPlaceUpgradeTag(shBytes, sess.UpgradeTag)
			if !matched {
				t.Fatal("expected MatchInPlaceUpgradeTag=true")
			}
			tlsCli, err := UpgradeClientInPlaceREALITY(cConn, shBytes[shRecLen:], sess, shBytes[:shRecLen], 3*time.Second)
			if err != nil {
				t.Fatalf("UpgradeClientInPlaceREALITY: %v", err)
			}
			b0 := make([]byte, 64)
			n, err := tlsCli.Read(b0)
			if err != nil || string(b0[:n]) != "0.5rtt-tls12-sh" {
				t.Fatalf("0.5-RTT read mismatch: got %q err=%v", string(b0[:n]), err)
			}
			if _, err := tlsCli.Write([]byte("client-key-exchange")); err != nil {
				t.Fatal(err)
			}
			n, err = tlsCli.Read(b0)
			if err != nil || string(b0[:n]) != "srv-app-reply" {
				t.Fatalf("app read mismatch: got %q err=%v", string(b0[:n]), err)
			}
			if _, err := tlsCli.Read(b0); err != io.EOF {
				t.Fatalf("expected EOF on server close_notify, got %v", err)
			}
			if sErr := <-srvErrCh; sErr != nil {
				t.Fatalf("server error: %v", sErr)
			}
			if echCtx.upgradeTag != sess.UpgradeTag || echCtx.authKey != sess.AuthKey || echCtx.visionUUID != sess.VisionUUID {
				t.Fatal("lazy derived upgrade material mismatch between client and server after handshake")
			}
		})
	}

	// Wrong upgradeTag must not match (so real TLS 1.3 ServerHello splices normally).
	shPlain := makeRawServerHello([32]byte{1, 2, 3}, true, 0)
	if matched, _ := MatchInPlaceUpgradeTag(wrapTLSRecord(0x16, shPlain), [16]byte{9, 9, 9}); matched {
		t.Fatal("expected mismatched ServerHello random not to match")
	}
}

func TestInPlaceHardeningEdgeCases(t *testing.T) {
	// 1. pickInPlaceParams preserves client preference order (X25519MLKEM768 first).
	_, grpPQ, ok := pickInPlaceParams([]byte{0x13, 0x01}, []uint16{tlsGroupX25519MLKEM768, tlsGroupX25519})
	if !ok || grpPQ != tlsGroupX25519MLKEM768 {
		t.Fatalf("expected X25519MLKEM768 preferred when listed first, got grp=0x%04x ok=%v", grpPQ, ok)
	}
	_, grpCl, ok := pickInPlaceParams([]byte{0x13, 0x01}, []uint16{tlsGroupX25519, tlsGroupX25519MLKEM768})
	if !ok || grpCl != tlsGroupX25519 {
		t.Fatalf("expected X25519 preferred when listed first, got grp=0x%04x ok=%v", grpCl, ok)
	}
	if _, _, ok := pickInPlaceParams([]byte{0x13, 0x01}, []uint16{0x0017}); ok {
		t.Fatal("expected P-256-only key_share to reject in-place upgrade")
	}

	// 2. Build a valid in-place upgraded pair to test timeout resume, plaintext alert/CCS rejection, and Close deadlock.
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	serverPub := priv.PublicKey()
	serverPubBytes := serverPub.Bytes()
	secret := "hardening-secret"
	salt := deriveECHSalt(secret)
	allowedSNIs := map[string]bool{"cover.example.com": true}
	target := SpliceTarget{AddrType: echAtypDomain, Domain: "hardening.example.com", Port: 443}
	ch, _ := parseClientHello(buildTestClientHelloWithParams("hardening.example.com", tlsCipherAES128GCM, tlsGroupX25519))
	now := time.Now()
	sess, err := MaskECHClientHelloSession(ch, serverPub, serverPubBytes, salt, "cover.example.com", target, [16]byte{}, now)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, echCtx, err := unmaskECHClientHelloWithContext(sess.MaskedCH, priv, serverPubBytes, salt[:], allowedSNIs, now, time.Minute, nil)
	if err != nil {
		t.Fatal(err)
	}

	dialLoopback := func(t *testing.T) (stdnet.Conn, stdnet.Conn) {
		ln, lErr := stdnet.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			t.Fatal(lErr)
		}
		defer ln.Close()
		c, dErr := stdnet.Dial("tcp", ln.Addr().String())
		if dErr != nil {
			t.Fatal(dErr)
		}
		s, aErr := ln.Accept()
		if aErr != nil {
			_ = c.Close()
			t.Fatal(aErr)
		}
		return c, s
	}

	// 2a. Mid-record read timeout resumes cleanly without desync.
	c1, s1 := dialLoopback(t)
	defer c1.Close()
	defer s1.Close()
	srvErrCh := make(chan error, 1)
	go func() {
		tlsSrv, sErr := UpgradeServerInPlaceREALITY(s1, echCtx)
		if sErr != nil {
			srvErrCh <- sErr
			return
		}
		if sErr := tlsSrv.ReadClientFinished(3 * time.Second); sErr != nil {
			srvErrCh <- sErr
			return
		}
		// Trickle raw bytes directly around Read timeout by sending via Write after delay
		time.Sleep(120 * time.Millisecond)
		if _, wErr := tlsSrv.Write([]byte("resumed-after-timeout")); wErr != nil {
			srvErrCh <- wErr
			return
		}
		_ = tlsSrv.CloseWrite()
		srvErrCh <- nil
	}()
	shBytes, kind, rErr := ReadSpliceServerHello(c1, 3*time.Second)
	if rErr != nil || kind != SHTLS13 {
		t.Fatalf("ReadSpliceServerHello: %v", rErr)
	}
	matched, shRecLen := MatchInPlaceUpgradeTag(shBytes, sess.UpgradeTag)
	if !matched {
		t.Fatal("tag mismatch")
	}
	tlsCli, err := UpgradeClientInPlaceREALITY(c1, shBytes[shRecLen:], sess, shBytes[:shRecLen], 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = tlsCli.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	out := make([]byte, 64)
	if _, rErr := tlsCli.Read(out); rErr == nil {
		t.Fatal("expected timeout before server write")
	}
	_ = tlsCli.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, rErr := tlsCli.Read(out)
	if rErr != nil || string(out[:n]) != "resumed-after-timeout" {
		t.Fatalf("timeout resume failed: %q err=%v", string(out[:n]), rErr)
	}
	if sErr := <-srvErrCh; sErr != nil {
		t.Fatalf("srv error: %v", sErr)
	}

	// 2b. Post-handshake unauthenticated plaintext Alert & CCS must be rejected (never io.EOF).
	c2, s2 := dialLoopback(t)
	defer c2.Close()
	defer s2.Close()
	go func() {
		tlsSrv, sErr := UpgradeServerInPlaceREALITY(s2, echCtx)
		if sErr != nil {
			return
		}
		_ = tlsSrv.ReadClientFinished(3 * time.Second)
		// Inject unauthenticated plaintext TLS alert directly on raw socket
		_, _ = s2.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00})
	}()
	shBytes2, _, _ := ReadSpliceServerHello(c2, 3*time.Second)
	_, shRecLen2 := MatchInPlaceUpgradeTag(shBytes2, sess.UpgradeTag)
	tlsCli2, err := UpgradeClientInPlaceREALITY(c2, shBytes2[shRecLen2:], sess, shBytes2[:shRecLen2], 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, rErr := tlsCli2.Read(out); rErr == nil || errors.Is(rErr, io.EOF) {
		t.Fatalf("expected non-EOF fatal error on unauthenticated plaintext alert, got %v", rErr)
	}

	// 2c. Close() while writer goroutine is blocked must NOT deadlock.
	c3, s3 := dialLoopback(t)
	defer s3.Close()
	go func() {
		tlsSrv, _ := UpgradeServerInPlaceREALITY(s3, echCtx)
		if tlsSrv != nil {
			_ = tlsSrv.ReadClientFinished(3 * time.Second)
		}
	}()
	shBytes3, _, _ := ReadSpliceServerHello(c3, 3*time.Second)
	_, shRecLen3 := MatchInPlaceUpgradeTag(shBytes3, sess.UpgradeTag)
	tlsCli3, err := UpgradeClientInPlaceREALITY(c3, shBytes3[shRecLen3:], sess, shBytes3[:shRecLen3], 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	writeDone := make(chan error, 1)
	go func() {
		chunk := make([]byte, 256*1024)
		for {
			if _, wErr := tlsCli3.Write(chunk); wErr != nil {
				writeDone <- wErr
				return
			}
		}
	}()
	time.Sleep(30 * time.Millisecond)
	closeStart := time.Now()
	_ = tlsCli3.Close()
	if time.Since(closeStart) > 500*time.Millisecond {
		t.Fatalf("Close() deadlocked against active writer (%v)", time.Since(closeStart))
	}
	<-writeDone
}

type failWriteStubConn struct {
	stdnet.Conn
	writeErr error
	readHook func([]byte) (int, error)
}

func (c *failWriteStubConn) Write(p []byte) (int, error) {
	if c.writeErr != nil {
		return 0, c.writeErr
	}
	return len(p), nil
}

func (c *failWriteStubConn) Read(p []byte) (int, error) {
	if c.readHook != nil {
		return c.readHook(p)
	}
	return 0, io.EOF
}

func (c *failWriteStubConn) Close() error                     { return nil }
func (c *failWriteStubConn) LocalAddr() stdnet.Addr           { return &stdnet.TCPAddr{} }
func (c *failWriteStubConn) RemoteAddr() stdnet.Addr          { return &stdnet.TCPAddr{} }
func (c *failWriteStubConn) SetDeadline(time.Time) error      { return nil }
func (c *failWriteStubConn) SetReadDeadline(time.Time) error  { return nil }
func (c *failWriteStubConn) SetWriteDeadline(time.Time) error { return nil }

func TestInPlaceTLS13AndSpliceReaderRound2Regressions(t *testing.T) {
	suite, ok := getTLS13Suite(tlsCipherAES128GCM)
	if !ok {
		t.Fatal("missing AES128GCM suite")
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	// 1. Write() must return (0, err) instead of (len(p), err) when underlying write fails before flushing.
	wState, _ := newTLS13TrafficState(suite, key)
	rState, _ := newTLS13TrafficState(suite, key)
	wantWErr := errors.New("injected write boom")
	conn1 := &InPlaceTLS13Conn{
		raw:        &failWriteStubConn{writeErr: wantWErr},
		cipher:     tlsCipherAES128GCM,
		readState:  rState,
		writeState: wState,
	}
	n, err := conn1.Write([]byte("hello world"))
	if n != 0 || !errors.Is(err, wantWErr) {
		t.Fatalf("Write failure returned n=%d err=%v, want n=0 err=%v", n, err, wantWErr)
	}

	// 2. Mid-record EOF must return io.ErrUnexpectedEOF (not io.EOF).
	reads := [][]byte{{0x17, 0x03, 0x03, 0x00, 0x20, 0x01, 0x02}}
	conn2 := &InPlaceTLS13Conn{
		raw: &failWriteStubConn{readHook: func(p []byte) (int, error) {
			if len(reads) == 0 {
				return 0, io.EOF
			}
			c := copy(p, reads[0])
			reads = reads[1:]
			return c, nil
		}},
		cipher:     tlsCipherAES128GCM,
		readState:  rState,
		writeState: wState,
	}
	if _, rErr := conn2.Read(make([]byte, 64)); !errors.Is(rErr, io.ErrUnexpectedEOF) {
		t.Fatalf("mid-record truncation returned %v, want io.ErrUnexpectedEOF", rErr)
	}

	// 3. Close() while another goroutine holds writeMu must still reject subsequent Write().
	conn3 := &InPlaceTLS13Conn{
		raw:        &failWriteStubConn{},
		cipher:     tlsCipherAES128GCM,
		readState:  rState,
		writeState: wState,
	}
	conn3.writeMu.Lock()
	_ = conn3.Close()
	conn3.writeMu.Unlock()
	if _, wErr := conn3.Write([]byte("after close")); !errors.Is(wErr, stdnet.ErrClosed) {
		t.Fatalf("Write after contended Close returned %v, want net.ErrClosed", wErr)
	}

	// 4. splicePrefixReader.ReadMultiBufferTimeout + Interrupt() interrupts InPlaceTLS13Conn and returns io.EOF.
	ln, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cRaw, err := stdnet.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	sRaw, err := ln.Accept()
	if err != nil {
		_ = cRaw.Close()
		t.Fatal(err)
	}
	defer cRaw.Close()
	defer sRaw.Close()

	tc := &InPlaceTLS13Conn{
		raw:        sRaw,
		cipher:     tlsCipherAES128GCM,
		readState:  rState,
		writeState: wState,
	}
	spr := newSplicePrefixReader(nil, sRaw)
	if !spr.setUpgradedAndFinishReady(tc, tc) {
		t.Fatal("expected setUpgradedAndFinishReady to succeed")
	}
	readRes := make(chan error, 1)
	go func() {
		_, rErr := spr.ReadMultiBufferTimeout(3 * time.Second)
		readRes <- rErr
	}()
	time.Sleep(25 * time.Millisecond)
	spr.Interrupt()
	select {
	case rErr := <-readRes:
		if !errors.Is(rErr, io.EOF) {
			t.Fatalf("interrupted ReadMultiBufferTimeout returned %v, want io.EOF", rErr)
		}
	case <-time.After(time.Second):
		t.Fatal("ReadMultiBufferTimeout did not wake on Interrupt")
	}
	if !tc.interrupted.Load() {
		t.Fatal("expected splicePrefixReader.Interrupt() to interrupt InPlaceTLS13Conn")
	}
}

func TestWireV3CompactFormatAndGuards(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverPub := priv.PublicKey()
	serverPubBytes := serverPub.Bytes()
	secret := "wire-v3-compact-secret"
	salt := deriveECHSalt(secret)
	coverSNI := "cover.example.com"
	now := time.Unix(1770000000, 0)
	wantUUID := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	decryptRawPT := func(masked []byte) ([]byte, []byte) {
		ch, pErr := parseClientHello(masked)
		if pErr != nil {
			t.Fatal(pErr)
		}
		echData := ch.extensions[ch.echExtIdx].data
		pLen := int(binary.BigEndian.Uint16(echData[40:42]))
		ephPub, kErr := ecdh.X25519().NewPublicKey(echData[8:40])
		if kErr != nil {
			t.Fatal(kErr)
		}
		shared, sErr := priv.ECDH(ephPub)
		if sErr != nil {
			t.Fatal(sErr)
		}
		ctr, macKey, aErr := deriveECHEtM(shared, salt[:], echData[8:40], serverPubBytes, echData[5])
		if aErr != nil {
			t.Fatal(aErr)
		}
		aad, aadErr := buildECHOuterAAD(masked, ch.echExtDataOffset, pLen)
		if aadErr != nil {
			t.Fatal(aadErr)
		}
		pt, oErr := openECHPayloadEtM(ctr, macKey, aad, echData[echExtHeaderLen:echExtHeaderLen+pLen], nil)
		if oErr != nil {
			t.Fatalf("EtM open failed: %v", oErr)
		}
		return pt, aad
	}

	// 1. Matching SNI + port 443 sets SNIMatchesTarget + DefaultPort443 + TokenizedDomain and omits both origSNI and port.
	origMatch := buildTestClientHello("www.example.com", true)
	maskedMatch, err := MaskECHClientHello(origMatch, serverPub, secret, coverSNI,
		SpliceTarget{AddrType: echAtypDomain, Domain: "www.example.com", Port: 443}, wantUUID, now)
	if err != nil {
		t.Fatal(err)
	}
	ptMatch, _ := decryptRawPT(maskedMatch)
	if (ptMatch[0] & echVersionHeaderMask) != echWireV4Marker {
		t.Fatalf("ver_flags=0x%02x want marker 0x40", ptMatch[0])
	}
	flagsMatch := ptMatch[0] & echFlagMask
	if (flagsMatch & (echFlagSNIMatchesTarget | echFlagDefaultPort443 | echFlagTokenizedDomain)) != (echFlagSNIMatchesTarget | echFlagDefaultPort443 | echFlagTokenizedDomain) {
		t.Fatalf("expected SNIMatchesTarget|DefaultPort443|TokenizedDomain flags, got 0x%02x", flagsMatch)
	}
	gotTS24 := uint32(ptMatch[1])<<16 | uint32(ptMatch[2])<<8 | uint32(ptMatch[3])
	wantTS24 := uint32(now.Unix()) & 0x00ffffff
	if gotTS24 != wantTS24 {
		t.Fatalf("3B ts24 mismatch: got 0x%06x want 0x%06x", gotTS24, wantTS24)
	}
	wantShort := DeriveECHUserShortID(wantUUID)
	if gotShort := binary.BigEndian.Uint16(ptMatch[4:6]); gotShort != wantShort {
		t.Fatalf("shortID mismatch: got 0x%04x want 0x%04x", gotShort, wantShort)
	}

	// 2. Mismatched SNI (case difference) clears SNIMatchesTarget and restores exact case.
	origMixed := buildTestClientHello("WWW.Example.COM", true)
	maskedMixed, err := MaskECHClientHello(origMixed, serverPub, secret, coverSNI,
		SpliceTarget{AddrType: echAtypDomain, Domain: "www.example.com", Port: 8443}, wantUUID, now)
	if err != nil {
		t.Fatal(err)
	}
	ptMixed, _ := decryptRawPT(maskedMixed)
	if (ptMixed[0] & (echFlagSNIMatchesTarget | echFlagDefaultPort443)) != 0 {
		t.Fatalf("expected SNIMatchesTarget and DefaultPort443 cleared, got 0x%02x", ptMixed[0])
	}
	restoredMixed, gotTargetMixed, gotShortMixed, err := UnmaskECHClientHello(
		maskedMixed, priv, secret, map[string]bool{coverSNI: true}, now, time.Minute, nil,
	)
	if err != nil || !bytes.Equal(restoredMixed, origMixed) || gotTargetMixed.Port != 8443 || gotShortMixed != wantShort {
		t.Fatalf("mismatched SNI roundtrip failed: err=%v eq=%v target=%+v", err, bytes.Equal(restoredMixed, origMixed), gotTargetMixed)
	}

	// 3. Reject wrong version marker and non-zero padding bytes when re-sealed with valid EtM.
	reSeal := func(mutatedPT []byte, baseMasked []byte) []byte {
		ch, _ := parseClientHello(baseMasked)
		echData := ch.extensions[ch.echExtIdx].data
		pLen := int(binary.BigEndian.Uint16(echData[40:42]))
		ephPub, _ := ecdh.X25519().NewPublicKey(echData[8:40])
		shared, _ := priv.ECDH(ephPub)
		ctr, macKey, _ := deriveECHEtM(shared, salt[:], echData[8:40], serverPubBytes, echData[5])
		aad, _ := buildECHOuterAAD(baseMasked, ch.echExtDataOffset, pLen)
		out := append([]byte(nil), baseMasked...)
		ctStart := ch.echExtDataOffset + echExtHeaderLen
		sealECHPayloadEtM(ctr, macKey, aad, mutatedPT, out[ctStart:ctStart])
		return out
	}

	badPadPT := append([]byte(nil), ptMatch...)
	badPadPT[len(badPadPT)-2] = 0x01
	if _, _, _, err := UnmaskECHClientHello(reSeal(badPadPT, maskedMatch), priv, secret, map[string]bool{coverSNI: true}, now, time.Minute, nil); err == nil {
		t.Fatal("expected non-zero padding byte rejection")
	}

	v3PT := append([]byte(nil), ptMatch...)
	v3PT[0] = (v3PT[0] & echFlagMask) | 0x80 // non-v4 version bits
	if _, _, _, err := UnmaskECHClientHello(reSeal(v3PT, maskedMatch), priv, secret, map[string]bool{coverSNI: true}, now, time.Minute, nil); err == nil {
		t.Fatal("expected invalid version bits rejection")
	}
}

func makeFakeGREASEECHExtension(payloadLen int) tlsExtension {
	data := make([]byte, echExtHeaderLen+payloadLen)
	data[0] = echTypeOuter
	binary.BigEndian.PutUint16(data[1:3], echKDFHKDFSHA256)
	binary.BigEndian.PutUint16(data[3:5], echAEADAES128GCM)
	data[5] = 0x42
	binary.BigEndian.PutUint16(data[6:8], 32)
	_, _ = rand.Read(data[8:40])
	binary.BigEndian.PutUint16(data[40:42], uint16(payloadLen))
	_, _ = rand.Read(data[echExtHeaderLen:])
	return tlsExtension{typ: extECH, data: data}
}

func TestWireV4DomainTokenizerAndSizeMatrix(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	serverPub := priv.PublicKey()
	secret := "wire-v4-matrix-secret"
	coverSNI := "www.apple.com"
	wantUUID := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	now := time.Now().Truncate(time.Second)

	domains := []string{
		"example.com",
		"httpbin.org",
		"www.cloudflare.com",
		"cloudflare-ech.com",
		"www.google.com",
		"api.github.com",
		"raw.githubusercontent.com",
		"d3c33hcgiwev3.cloudfront.net",
		"fonts.googleapis.com",
		"lh3.googleusercontent.com",
		"r2---sn-nx5e6n7s.googlevideo.com",
		"cdn.discordapp.com",
		"api.openai.com",
		"api.anthropic.com",
		"www.apple.com",
		"dtwmv1.koi.ci",
		"www.wikipedia.org",
		"www.reddit.com",
		"video.twimg.com",
		"store.steampowered.com",
	}

	boundaryNow := time.Unix((1<<24)+2, 0)
	tsBeforeWrap := reconstructTimestamp24(boundaryNow, uint32((1<<24)-5))
	if delta := boundaryNow.Sub(tsBeforeWrap); delta != 7*time.Second {
		t.Fatalf("ts24 wraparound delta = %v, want 7s", delta)
	}

	greaseHits := 0
	totalChrome := 0
	for _, dom := range domains {
		if enc, ok := encodeDomainTokenized(dom); ok {
			dec, err := decodeDomainTokenized(enc)
			if err != nil || dec != dom {
				t.Fatalf("tokenizer roundtrip failed for %q: dec=%q err=%v", dom, dec, err)
			}
		}

		origNoECH := buildTestClientHello(dom, true)
		maskedNoECH, err := MaskECHClientHello(origNoECH, serverPub, secret, coverSNI,
			SpliceTarget{AddrType: echAtypDomain, Domain: dom, Port: 443}, wantUUID, now)
		if err != nil {
			t.Fatal(err)
		}
		restored, gotT, _, err := UnmaskECHClientHello(maskedNoECH, priv, secret, map[string]bool{coverSNI: true}, now, time.Minute, nil)
		if err != nil || !bytes.Equal(restored, origNoECH) || gotT.Domain != dom {
			t.Fatalf("no-origECH roundtrip failed for %q: %v", dom, err)
		}
		chNo, _ := parseClientHello(maskedNoECH)
		pLenNo := int(binary.BigEndian.Uint16(chNo.extensions[chNo.echExtIdx].data[40:42]))
		if pLenNo != 144 && pLenNo != 176 && pLenNo != 208 && pLenNo != 240 {
			t.Fatalf("expected no-origECH payload in Chrome GREASE bucket, got %d", pLenNo)
		}

		for _, gLen := range chromeGREASEPayloadLens {
			orig := buildTestClientHello(dom, true, makeFakeGREASEECHExtension(gLen))
			masked, err := MaskECHClientHello(orig, serverPub, secret, coverSNI,
				SpliceTarget{AddrType: echAtypDomain, Domain: dom, Port: 443}, wantUUID, now)
			if err != nil {
				t.Fatal(err)
			}
			restored, gotT, _, err := UnmaskECHClientHello(masked, priv, secret, map[string]bool{coverSNI: true}, now, time.Minute, nil)
			if err != nil || !bytes.Equal(restored, orig) || gotT.Domain != dom {
				t.Fatalf("GREASE %d roundtrip failed for %q: %v", gLen, dom, err)
			}
			ch, _ := parseClientHello(masked)
			pLen := int(binary.BigEndian.Uint16(ch.extensions[ch.echExtIdx].data[40:42]))
			if pLen < 144 || (pLen-16)%32 != 0 {
				t.Fatalf("RFC 9849 alignment violation: %d", pLen)
			}
			totalChrome++
			if pLen <= 240 {
				greaseHits++
			}
		}
	}
	if greaseHits == 0 || totalChrome == 0 {
		t.Fatalf("unexpected matrix stats: %d/%d", greaseHits, totalChrome)
	}
}

func TestWireV4RejectsInvalidFlagCombinations(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secret := "flag-validation-secret"
	salt := deriveECHSalt(secret)
	coverSNI := "www.apple.com"
	now := time.Now().Truncate(time.Second)

	sealCustomPT := func(pt []byte) []byte {
		baseCH := buildTestClientHello(coverSNI, true)
		ch, err := parseClientHello(baseCH)
		if err != nil {
			t.Fatal(err)
		}
		targetCTLen := 144
		echData := make([]byte, echExtHeaderLen+targetCTLen)
		echData[0] = echTypeOuter
		binary.BigEndian.PutUint16(echData[1:3], echKDFHKDFSHA256)
		binary.BigEndian.PutUint16(echData[3:5], echAEADAES128GCM)
		echData[5] = 0x11
		binary.BigEndian.PutUint16(echData[6:8], 32)
		copy(echData[8:40], ephPriv.PublicKey().Bytes())
		binary.BigEndian.PutUint16(echData[40:42], uint16(targetCTLen))
		insertAt := findECHInsertIdx(ch.extensions, ch.sniExtIdx)
		ch.extensions = insertTLSExtension(ch.extensions, insertAt, tlsExtension{typ: extECH, data: echData})

		outer, echDataOff, err := ch.serializeWithECHOffset()
		if err != nil {
			t.Fatal(err)
		}
		ctStart := echDataOff + echExtHeaderLen
		var aadStack [2048]byte
		aad, err := buildECHOuterAADInto(aadStack[:], outer, echDataOff, targetCTLen)
		if err != nil {
			t.Fatal(err)
		}
		shared, err := ephPriv.ECDH(priv.PublicKey())
		if err != nil {
			t.Fatal(err)
		}
		ctr, macKey, err := deriveECHEtM(shared, salt[:], ephPriv.PublicKey().Bytes(), priv.PublicKey().Bytes(), 0x11)
		if err != nil {
			t.Fatal(err)
		}
		ct := sealECHPayloadEtM(ctr, macKey, aad, pt, outer[ctStart:ctStart])
		if len(ct) != targetCTLen {
			t.Fatalf("unexpected ct len %d", len(ct))
		}
		return outer
	}

	// 1. CompactOrigECH (0x20) without HasOrigECH (0x04) must fail.
	ts24 := uint32(now.Unix()) & 0x00ffffff
	ptBadCompact := make([]byte, 144-echAuthTagLen)
	ptBadCompact[0] = echWireV4Marker | echFlagCompactOrigECH | echFlagDefaultPort443
	ptBadCompact[1], ptBadCompact[2], ptBadCompact[3] = byte(ts24>>16), byte(ts24>>8), byte(ts24)
	ptBadCompact[6] = echAtypIPv4
	copy(ptBadCompact[7:11], []byte{1, 1, 1, 1})
	ptBadCompact[11] = echNoSNIIdx
	ptBadCompact[len(ptBadCompact)-1] = byte(len(ptBadCompact) - 13)
	if _, _, _, err := UnmaskECHClientHello(sealCustomPT(ptBadCompact), priv, secret, map[string]bool{coverSNI: true}, now, time.Minute, nil); err == nil {
		t.Fatal("expected UnmaskECHClientHello to reject echFlagCompactOrigECH without echFlagHasOrigECH")
	}

	// 2. TokenizedDomain (0x10) with IPv4 target must fail.
	ptBadTokIP := make([]byte, 144-echAuthTagLen)
	ptBadTokIP[0] = echWireV4Marker | echFlagTokenizedDomain | echFlagDefaultPort443
	ptBadTokIP[1], ptBadTokIP[2], ptBadTokIP[3] = byte(ts24>>16), byte(ts24>>8), byte(ts24)
	ptBadTokIP[6] = echAtypIPv4
	copy(ptBadTokIP[7:11], []byte{1, 1, 1, 1})
	ptBadTokIP[11] = echNoSNIIdx
	ptBadTokIP[len(ptBadTokIP)-1] = byte(len(ptBadTokIP) - 13)
	if _, _, _, err := UnmaskECHClientHello(sealCustomPT(ptBadTokIP), priv, secret, map[string]bool{coverSNI: true}, now, time.Minute, nil); err == nil {
		t.Fatal("expected UnmaskECHClientHello to reject echFlagTokenizedDomain with IPv4 target")
	}
}
