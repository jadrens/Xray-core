package hysteria

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/apernet/quic-go"
	"github.com/xtls/xray-core/common"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol/tls/cert"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

func TestDatagram(t *testing.T) {
	run := func() (addr net.Addr, recv chan int64, cancel func()) {
		cert, _ := cert.MustGenerate(nil)
		Certificate := [][]byte{cert.Certificate}
		PrivateKey := common.Must2(x509.ParsePKCS8PrivateKey(cert.PrivateKey))

		tlsConf := &tls.Config{
			Certificates: []tls.Certificate{
				{
					Certificate: Certificate,
					PrivateKey:  PrivateKey,
				},
			},
			NextProtos: []string{"h3"},
		}

		quicConf := &quic.Config{
			InitialStreamReceiveWindow:     8388608,
			MaxStreamReceiveWindow:         8388608,
			InitialConnectionReceiveWindow: 8388608 * 5 / 2,
			MaxConnectionReceiveWindow:     8388608 * 5 / 2,
			MaxIdleTimeout:                 30 * time.Second,
			MaxIncomingStreams:             1024,
			DisablePathMTUDiscovery:        runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin",
			EnableDatagrams:                true,
			MaxDatagramFrameSize:           MaxDatagramFrameSize,
			AssumePeerMaxDatagramFrameSize: MaxDatagramFrameSize,
			DisablePathManager:             true,
		}

		pktConn := common.Must2(net.ListenPacket("udp", "127.0.0.1:0"))
		tr := &quic.Transport{Conn: pktConn}
		l := common.Must2(tr.Listen(tlsConf, quicConf))

		recv = make(chan int64)
		ctx, cancel := context.WithCancel(context.Background())

		go func() {
			defer pktConn.Close()
			defer tr.Close()
			defer l.Close()
			defer close(recv)

			var buf [1500]byte
			for {
				conn, err := l.Accept(ctx)
				if err != nil {
					if !errors.Is(err, context.Canceled) {
						t.Error(err)
					}
					break
				}
				err = conn.SendDatagram(buf[:])
				var qErr *quic.DatagramTooLargeError
				if !errors.As(err, &qErr) {
					t.Error(err)
				}
				recv <- qErr.MaxDatagramPayloadSize
				defer conn.CloseWithError(0, "")
			}
		}()

		return l.Addr(), recv, cancel
	}

	addr, recv, cancel := run()

	t.Run("With ChromeParrot", func(t *testing.T) {
		tlsConf := &tls.Config{
			InsecureSkipVerify: true,
		}

		quicConf := &quic.Config{
			InitialStreamReceiveWindow:     8388608,
			MaxStreamReceiveWindow:         8388608,
			InitialConnectionReceiveWindow: 8388608 * 5 / 2,
			MaxConnectionReceiveWindow:     8388608 * 5 / 2,
			MaxIdleTimeout:                 30 * time.Second,
			KeepAlivePeriod:                10 * time.Second,
			DisablePathMTUDiscovery:        runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin",
			ChromeParrot:                   true,
			EnableDatagrams:                true,
			MaxDatagramFrameSize:           MaxDatagramFrameSize,
			OmitMaxDatagramFrameSize:       true,
			DisablePathManager:             true,
		}

		pktConn := common.Must2(net.ListenPacket("udp", "127.0.0.1:0"))
		tr := &quic.Transport{Conn: pktConn, ConnectionIDGenerator: quic.ZeroLengthConnectionIDGenerator{}}
		conn := common.Must2(tr.DialEarly(context.Background(), addr, tlsConf, quicConf))

		defer pktConn.Close()
		defer tr.Close()
		defer conn.CloseWithError(0, "")

		var buf [1500]byte
		err := conn.SendDatagram(buf[:])
		var qErr *quic.DatagramTooLargeError
		if !errors.As(err, &qErr) || qErr.MaxDatagramPayloadSize != 1197 {
			t.Error(err)
		}
		if server := <-recv; server != 1243 {
			t.Error(server)
		}
	})

	t.Run("Without ChromeParrot", func(t *testing.T) {
		tlsConf := &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h3"},
		}

		quicConf := &quic.Config{
			InitialStreamReceiveWindow:     8388608,
			MaxStreamReceiveWindow:         8388608,
			InitialConnectionReceiveWindow: 8388608 * 5 / 2,
			MaxConnectionReceiveWindow:     8388608 * 5 / 2,
			MaxIdleTimeout:                 30 * time.Second,
			KeepAlivePeriod:                10 * time.Second,
			DisablePathMTUDiscovery:        runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin",
			ChromeParrot:                   false,
			EnableDatagrams:                true,
			MaxDatagramFrameSize:           MaxDatagramFrameSize,
			OmitMaxDatagramFrameSize:       true,
			DisablePathManager:             true,
		}

		pktConn := common.Must2(net.ListenPacket("udp", "127.0.0.1:0"))
		tr := &quic.Transport{Conn: pktConn}
		conn := common.Must2(tr.DialEarly(context.Background(), addr, tlsConf, quicConf))

		defer pktConn.Close()
		defer tr.Close()
		defer conn.CloseWithError(0, "")

		var buf [1500]byte
		err := conn.SendDatagram(buf[:])
		var qErr *quic.DatagramTooLargeError
		if !errors.As(err, &qErr) || qErr.MaxDatagramPayloadSize != 1197 {
			t.Error(err)
		}
		if server := <-recv; server != 1197 {
			t.Error(server)
		}
	})

	cancel()
}

func newTestServerStreamConfig(t *testing.T, auth string, enableZeroRtt bool) *internet.MemoryStreamConfig {
	t.Helper()
	generated, err := cert.Generate(nil, cert.DNSNames("localhost"))
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := generated.ToPEM()
	tlsCfg := &xtls.Config{
		Certificate: []*xtls.Certificate{
			{
				Certificate: certPEM,
				Key:         keyPEM,
			},
		},
		EnableSessionResumption: true,
	}
	return &internet.MemoryStreamConfig{
		ProtocolName: protocolName,
		ProtocolSettings: &Config{
			Auth:           auth,
			UdpIdleTimeout: 60,
			EnableZeroRtt:  enableZeroRtt,
		},
		SecurityType:     "tls",
		SecuritySettings: tlsCfg,
	}
}

func newTestClientStreamConfig(auth string, enableZeroRtt bool) *internet.MemoryStreamConfig {
	return &internet.MemoryStreamConfig{
		ProtocolName: protocolName,
		ProtocolSettings: &Config{
			Auth:           auth,
			UdpIdleTimeout: 60,
			EnableZeroRtt:  enableZeroRtt,
		},
		SecurityType: "tls",
		SecuritySettings: &xtls.Config{
			ServerName:              "localhost",
			EnableSessionResumption: true,
		},
		QuicParams: &internet.QuicParams{
			DisableChromeParrot: true,
		},
	}
}

func TestZeroRTT(t *testing.T) {
	const authPass = "test-0rtt-secret"

	serverStreamCfg := newTestServerStreamConfig(t, authPass, true)
	listener, err := Listen(context.Background(), xnet.ParseAddress("127.0.0.1"), 0, serverStreamCfg, func(conn stat.Connection) {
		go func() {
			defer conn.Close()
			buf := make([]byte, 1024)
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			_, _ = conn.Write(buf[:n])
		}()
	})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	udpAddr := listener.Addr().(*net.UDPAddr)
	dest := xnet.UDPDestination(xnet.ParseAddress("127.0.0.1"), xnet.Port(udpAddr.Port))

	t.Run("ZeroRTTReconnectAndStream", func(t *testing.T) {
		clientStreamCfg := newTestClientStreamConfig(authPass, true)
		clientTLS := xtls.ConfigFromStreamSettings(clientStreamCfg).GetTLSConfig(xtls.WithDestination(dest))
		clientTLS.InsecureSkipVerify = true
		c := &client{
			lock:       make(chan struct{}, 1),
			dest:       dest,
			config:     clientStreamCfg.ProtocolSettings.(*Config),
			tlsConfig:  clientTLS,
			quicParams: clientStreamCfg.QuicParams,
		}
		defer func() {
			if c.conn != nil {
				c.close()
			}
		}()

		// 1st connection: cold 1-RTT handshake, caches TLS 1.3 session ticket.
		conn1, err := c.tcp(context.Background())
		if err != nil {
			t.Fatalf("cold dial failed: %v", err)
		}
		if _, err := conn1.Write([]byte("ping-1")); err != nil {
			t.Fatalf("cold write failed: %v", err)
		}
		buf := make([]byte, 64)
		n, err := conn1.Read(buf)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("cold read failed: %v", err)
		}
		if string(buf[:n]) != "ping-1" {
			t.Fatalf("cold echo mismatch: got %q", string(buf[:n]))
		}
		_ = conn1.Close()

		// Give NewSessionTicket a brief moment to arrive and be stored in ClientSessionCache.
		time.Sleep(50 * time.Millisecond)

		// Force close QUIC connection to trigger a reconnect.
		c.close()

		// 2nd connection: should use QUIC 0-RTT early data for both POST /auth and the TCP stream.
		conn2, err := c.tcp(context.Background())
		if err != nil {
			t.Fatalf("0-RTT dial failed: %v", err)
		}
		if _, err := conn2.Write([]byte("ping-0rtt")); err != nil {
			t.Fatalf("0-RTT write failed: %v", err)
		}
		n, err = conn2.Read(buf)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("0-RTT read failed: %v", err)
		}
		if string(buf[:n]) != "ping-0rtt" {
			t.Fatalf("0-RTT echo mismatch: got %q", string(buf[:n]))
		}
		_ = conn2.Close()

		// Wait for handshake completion so ConnectionState reflects final 0-RTT status.
		<-c.conn.HandshakeComplete()
		state := c.conn.ConnectionState()
		if !state.TLS.DidResume {
			t.Fatalf("expected TLS session resumption on reconnect, got DidResume=false")
		}
		if !state.Used0RTT {
			t.Fatalf("expected QUIC Used0RTT=true on reconnect, got false")
		}
	})

	t.Run("ZeroRTTWithChromeParrot", func(t *testing.T) {
		clientStreamCfg := newTestClientStreamConfig(authPass, true)
		clientStreamCfg.QuicParams.DisableChromeParrot = false
		clientTLS := xtls.ConfigFromStreamSettings(clientStreamCfg).GetTLSConfig(xtls.WithDestination(dest))
		clientTLS.InsecureSkipVerify = true
		c := &client{
			lock:       make(chan struct{}, 1),
			dest:       dest,
			config:     clientStreamCfg.ProtocolSettings.(*Config),
			tlsConfig:  clientTLS,
			quicParams: clientStreamCfg.QuicParams,
		}
		defer func() {
			if c.conn != nil {
				c.close()
			}
		}()

		conn1, err := c.tcp(context.Background())
		if err != nil {
			t.Fatalf("cold dial (ChromeParrot) failed: %v", err)
		}
		if _, err := conn1.Write([]byte("cp-1")); err != nil {
			t.Fatalf("cold write failed: %v", err)
		}
		buf := make([]byte, 64)
		n, err := conn1.Read(buf)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("cold read failed: %v", err)
		}
		if string(buf[:n]) != "cp-1" {
			t.Fatalf("cold echo mismatch: got %q", string(buf[:n]))
		}
		_ = conn1.Close()

		time.Sleep(50 * time.Millisecond)
		c.close()

		conn2, err := c.tcp(context.Background())
		if err != nil {
			t.Fatalf("0-RTT dial (ChromeParrot) failed: %v", err)
		}
		if _, err := conn2.Write([]byte("cp-0rtt")); err != nil {
			t.Fatalf("0-RTT write failed: %v", err)
		}
		n, err = conn2.Read(buf)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("0-RTT read failed: %v", err)
		}
		if string(buf[:n]) != "cp-0rtt" {
			t.Fatalf("0-RTT echo mismatch: got %q", string(buf[:n]))
		}
		_ = conn2.Close()

		<-c.conn.HandshakeComplete()
		state := c.conn.ConnectionState()
		if !state.TLS.DidResume {
			t.Fatalf("expected DidResume=true with ChromeParrot")
		}
		if !state.Used0RTT {
			t.Fatalf("expected Used0RTT=true with ChromeParrot")
		}
	})

	t.Run("StandardClientAgainstZeroRTTServer", func(t *testing.T) {
		clientStreamCfg := newTestClientStreamConfig(authPass, false)
		clientTLS := xtls.ConfigFromStreamSettings(clientStreamCfg).GetTLSConfig(xtls.WithDestination(dest))
		clientTLS.InsecureSkipVerify = true
		c := &client{
			lock:       make(chan struct{}, 1),
			dest:       dest,
			config:     clientStreamCfg.ProtocolSettings.(*Config),
			tlsConfig:  clientTLS,
			quicParams: clientStreamCfg.QuicParams,
		}
		defer func() {
			if c.conn != nil {
				c.close()
			}
		}()

		conn, err := c.tcp(context.Background())
		if err != nil {
			t.Fatalf("standard dial failed: %v", err)
		}
		if _, err := conn.Write([]byte("hello-std")); err != nil {
			t.Fatalf("standard write failed: %v", err)
		}
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("standard read failed: %v", err)
		}
		if string(buf[:n]) != "hello-std" {
			t.Fatalf("standard echo mismatch: got %q", string(buf[:n]))
		}
		_ = conn.Close()
	})

	t.Run("ZeroRTTDefaultClientTLS", func(t *testing.T) {
		// Default tlsSettings has EnableSessionResumption=false; EnableZeroRtt should still resume.
		clientStreamCfg := newTestClientStreamConfig(authPass, true)
		clientStreamCfg.SecuritySettings.(*xtls.Config).EnableSessionResumption = false
		clientTLS := xtls.ConfigFromStreamSettings(clientStreamCfg).GetTLSConfig(xtls.WithDestination(dest))
		clientTLS.InsecureSkipVerify = true
		c := &client{
			lock:       make(chan struct{}, 1),
			dest:       dest,
			config:     clientStreamCfg.ProtocolSettings.(*Config),
			tlsConfig:  clientTLS,
			quicParams: clientStreamCfg.QuicParams,
		}
		defer func() {
			if c.conn != nil {
				c.close()
			}
		}()

		conn1, err := c.tcp(context.Background())
		if err != nil {
			t.Fatalf("cold dial failed: %v", err)
		}
		_, _ = conn1.Write([]byte("def-1"))
		buf := make([]byte, 64)
		n, err := conn1.Read(buf)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("cold read failed: %v", err)
		}
		if string(buf[:n]) != "def-1" {
			t.Fatalf("cold echo mismatch: got %q", string(buf[:n]))
		}
		_ = conn1.Close()

		time.Sleep(50 * time.Millisecond)
		c.close()

		conn2, err := c.tcp(context.Background())
		if err != nil {
			t.Fatalf("0-RTT dial failed: %v", err)
		}
		_, _ = conn2.Write([]byte("def-0rtt"))
		n, err = conn2.Read(buf)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("0-RTT read failed: %v", err)
		}
		if string(buf[:n]) != "def-0rtt" {
			t.Fatalf("0-RTT echo mismatch: got %q", string(buf[:n]))
		}
		_ = conn2.Close()

		<-c.conn.HandshakeComplete()
		state := c.conn.ConnectionState()
		if !state.TLS.DidResume || !state.Used0RTT {
			t.Fatalf("expected DidResume=true Used0RTT=true with default client TLS, got DidResume=%v Used0RTT=%v", state.TLS.DidResume, state.Used0RTT)
		}
	})

	t.Run("ZeroRTTRejectedRecovery", func(t *testing.T) {
		echoHandler := func(conn stat.Connection) {
			go func() {
				defer conn.Close()
				buf := make([]byte, 1024)
				n, err := conn.Read(buf)
				if err != nil {
					return
				}
				_, _ = conn.Write(buf[:n])
			}()
		}

		srv1Cfg := newTestServerStreamConfig(t, authPass, true)
		ln1, err := Listen(context.Background(), xnet.ParseAddress("127.0.0.1"), 0, srv1Cfg, echoHandler)
		if err != nil {
			t.Fatal(err)
		}
		port := xnet.Port(ln1.Addr().(*net.UDPAddr).Port)
		rejDest := xnet.UDPDestination(xnet.ParseAddress("127.0.0.1"), port)

		clientStreamCfg := newTestClientStreamConfig(authPass, true)
		clientTLS := xtls.ConfigFromStreamSettings(clientStreamCfg).GetTLSConfig(xtls.WithDestination(rejDest))
		clientTLS.InsecureSkipVerify = true
		c := &client{
			lock:       make(chan struct{}, 1),
			dest:       rejDest,
			config:     clientStreamCfg.ProtocolSettings.(*Config),
			tlsConfig:  clientTLS,
			quicParams: clientStreamCfg.QuicParams,
		}
		defer func() {
			if c.conn != nil {
				c.close()
			}
		}()

		// 1st connection: caches 0-RTT ticket from server 1.
		conn1, err := c.tcp(context.Background())
		if err != nil {
			t.Fatalf("cold dial failed: %v", err)
		}
		_, _ = conn1.Write([]byte("before-restart"))
		buf := make([]byte, 64)
		n, err := conn1.Read(buf)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("cold read failed: %v", err)
		}
		if string(buf[:n]) != "before-restart" {
			t.Fatalf("cold echo mismatch: got %q", string(buf[:n]))
		}
		_ = conn1.Close()
		time.Sleep(50 * time.Millisecond)

		// Restart server on the same port with a brand new TLS ticket key (forces 0-RTT rejection).
		c.close()
		_ = ln1.Close()

		srv2Cfg := newTestServerStreamConfig(t, authPass, true)
		ln2, err := Listen(context.Background(), xnet.ParseAddress("127.0.0.1"), port, srv2Cfg, echoHandler)
		if err != nil {
			t.Fatal(err)
		}
		defer ln2.Close()

		// Reconnect: 0-RTT is rejected by server 2, client must recover via NextConnection and replay first stream.
		conn2, err := c.tcp(context.Background())
		if err != nil {
			t.Fatalf("post-restart dial failed: %v", err)
		}
		if _, err := conn2.Write([]byte("after-reject")); err != nil {
			t.Fatalf("post-restart write failed: %v", err)
		}
		n, err = conn2.Read(buf)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("post-restart read failed: %v", err)
		}
		if string(buf[:n]) != "after-reject" {
			t.Fatalf("post-restart echo mismatch: got %q", string(buf[:n]))
		}
		_ = conn2.Close()

		// Wait for new ticket from server 2, then reconnect and verify 0-RTT works again!
		time.Sleep(50 * time.Millisecond)
		c.close()

		conn3, err := c.tcp(context.Background())
		if err != nil {
			t.Fatalf("2nd reconnect dial failed: %v", err)
		}
		if _, err := conn3.Write([]byte("0rtt-again")); err != nil {
			t.Fatalf("2nd reconnect write failed: %v", err)
		}
		n, err = conn3.Read(buf)
		if err != nil && !errors.Is(err, io.EOF) {
			t.Fatalf("2nd reconnect read failed: %v", err)
		}
		if string(buf[:n]) != "0rtt-again" {
			t.Fatalf("2nd reconnect echo mismatch: got %q", string(buf[:n]))
		}
		_ = conn3.Close()

		<-c.conn.HandshakeComplete()
		state := c.conn.ConnectionState()
		if !state.TLS.DidResume || !state.Used0RTT {
			t.Fatalf("expected 0-RTT to work again after recovery, got DidResume=%v Used0RTT=%v", state.TLS.DidResume, state.Used0RTT)
		}
	})
}
