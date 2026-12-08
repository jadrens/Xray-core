package proxy

import (
	stdnet "net"
	"testing"

	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"
)

func TestTFOSplitWriteConnRawAndUnwrap(t *testing.T) {
	ln, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	defer ln.Close()

	accepted := make(chan stdnet.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		} else {
			close(accepted)
		}
	}()

	tcpConn, err := stdnet.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dial failed: %v", err)
	}
	defer tcpConn.Close()
	srvConn := <-accepted
	if srvConn != nil {
		defer srvConn.Close()
	}

	splitConn := internet.NewTFOSplitWriteConn(tcpConn)
	statConn := &stat.CounterConnection{Connection: splitConn}

	if !IsRAWTransportWithoutSecurity(statConn) {
		t.Fatal("IsRAWTransportWithoutSecurity should be true for TFOSplitWriteConn wrapping *net.TCPConn")
	}

	got, _, _ := UnwrapRawConn(statConn)
	if got != splitConn {
		t.Fatalf("UnwrapRawConn before first write unwrapped to %T, want *internet.TFOSplitWriteConn", got)
	}

	if _, err := splitConn.Write([]byte("hello")); err != nil {
		t.Fatalf("write failed: %v", err)
	}

	got, _, _ = UnwrapRawConn(statConn)
	if got != tcpConn {
		t.Fatalf("UnwrapRawConn after first write = %T, want *net.TCPConn", got)
	}
}
