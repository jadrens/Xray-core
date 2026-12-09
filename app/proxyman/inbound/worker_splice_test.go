package inbound

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	stdnet "net"
	"testing"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/log"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/reality"
	"github.com/xtls/xray-core/transport/internet/stat"
	tcptransport "github.com/xtls/xray-core/transport/internet/tcp"
)

type stubDispatcher struct {
	calls       int
	lastInbound *session.Inbound
	lastAccess  *log.AccessMessage
}

func (d *stubDispatcher) Type() interface{} { return routing.DispatcherType() }
func (d *stubDispatcher) Start() error      { return nil }
func (d *stubDispatcher) Close() error      { return nil }
func (d *stubDispatcher) Dispatch(context.Context, net.Destination) (*transport.Link, error) {
	return nil, nil
}
func (d *stubDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	d.calls++
	d.lastInbound = session.InboundFromContext(ctx)
	d.lastAccess = log.AccessMessageFromContext(ctx)
	return nil
}

type stubVLESSProxy struct {
	users        map[[16]byte]*protocol.MemoryUser
	strictErr    error
	strictCalled int
}

func (p *stubVLESSProxy) Network() []net.Network { return []net.Network{net.Network_TCP} }
func (p *stubVLESSProxy) Process(context.Context, net.Network, stat.Connection, routing.Dispatcher) error {
	return nil
}
func (p *stubVLESSProxy) LookupUser(id [16]byte) *protocol.MemoryUser {
	return p.users[id]
}
func (p *stubVLESSProxy) LookupUserByShortID(shortID uint16) *protocol.MemoryUser {
	for id, u := range p.users {
		if reality.DeriveECHUserShortID(id) == shortID {
			return u
		}
	}
	return nil
}
func (p *stubVLESSProxy) EnableStrictShortIDs() error {
	p.strictCalled++
	return p.strictErr
}

func TestSpliceDispatchUserLookupAndFailClosed(t *testing.T) {
	userID := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	unknownID := [16]byte{9, 9, 9, 9}
	wantShortID := reality.DeriveECHUserShortID(userID)
	unknownShortID := reality.DeriveECHUserShortID(unknownID)
	wantUser := &protocol.MemoryUser{Email: "jadren_twmv1"}

	disp := &stubDispatcher{}
	w := &tcpWorker{
		address:    net.LocalHostIP,
		port:       443,
		tag:        "vless-in",
		proxy:      &stubVLESSProxy{users: map[[16]byte]*protocol.MemoryUser{userID: wantUser}},
		dispatcher: disp,
		ctx:        context.Background(),
	}

	ln, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c1, err := stdnet.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	c2, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()

	// 1. Unknown short ID must fail-closed before makeLink or DispatchLink.
	makeLinkCalled := false
	err = w.spliceDispatch(net.TCPDestination(net.DomainAddress("example.com"), 443), unknownShortID, c2, func(statConn stdnet.Conn, cancel context.CancelFunc) (*session.Inbound, *transport.Link, func()) {
		makeLinkCalled = true
		return &session.Inbound{}, &transport.Link{}, nil
	})
	if err == nil {
		t.Fatal("expected spliceDispatch to reject unknown user short ID")
	}
	if makeLinkCalled || disp.calls != 0 {
		t.Fatalf("expected fail-closed before dispatch, makeLinkCalled=%v dispCalls=%d", makeLinkCalled, disp.calls)
	}

	// 2. Valid short ID must populate inbound.User and AccessMessage.Email.
	err = w.spliceDispatch(net.TCPDestination(net.DomainAddress("example.com"), 443), wantShortID, c2, func(statConn stdnet.Conn, cancel context.CancelFunc) (*session.Inbound, *transport.Link, func()) {
		return &session.Inbound{}, &transport.Link{}, nil
	})
	if err != nil {
		t.Fatalf("spliceDispatch failed for valid user: %v", err)
	}
	if disp.calls != 1 || disp.lastInbound == nil || disp.lastInbound.User != wantUser {
		t.Fatalf("expected inbound.User=%v, got %+v", wantUser, disp.lastInbound)
	}
	if disp.lastInbound.Name != "reality-ech-splice" || disp.lastInbound.Tag != "vless-in" {
		t.Fatalf("unexpected inbound metadata: name=%q tag=%q", disp.lastInbound.Name, disp.lastInbound.Tag)
	}
	if disp.lastAccess == nil || disp.lastAccess.Email != "jadren_twmv1" || disp.lastAccess.Status != log.AccessAccepted {
		t.Fatalf("unexpected AccessMessage: %+v", disp.lastAccess)
	}
}

func TestTCPWorkerStrictShortIDScopedToEchSplice(t *testing.T) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	makeRealityStream := func(enableEchSplice bool) *internet.MemoryStreamConfig {
		return &internet.MemoryStreamConfig{
			ProtocolName:     "tcp",
			ProtocolSettings: &tcptransport.Config{},
			SecurityType:     "reality",
			SecuritySettings: &reality.Config{
				Dest:            "example.com:443",
				ServerNames:     []string{"example.com"},
				PrivateKey:      priv.Bytes(),
				ShortIds:        [][]byte{make([]byte, 8)},
				EnableEchSplice: enableEchSplice,
			},
		}
	}

	// Pick an unused local TCP port (transport/internet rejects port 0).
	tmpLn, err := stdnet.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	freePort := net.Port(tmpLn.Addr().(*stdnet.TCPAddr).Port)
	_ = tmpLn.Close()

	// 1. When enable-ech-splice is false, Start() must NOT enforce strict short-ID checks.
	proxyOff := &stubVLESSProxy{strictErr: errors.New("colliding short ID")}
	wOff := &tcpWorker{
		address: net.LocalHostIP,
		port:    freePort,
		proxy:   proxyOff,
		stream:  makeRealityStream(false),
		ctx:     context.Background(),
	}
	if err := wOff.Start(); err != nil {
		t.Fatalf("expected Start() with EnableEchSplice=false to succeed, got: %v", err)
	}
	_ = wOff.Close()
	if proxyOff.strictCalled != 0 {
		t.Fatalf("expected EnableStrictShortIDs not to be called when EnableEchSplice=false, got %d", proxyOff.strictCalled)
	}

	// 2. When enable-ech-splice is true, Start() must enforce strict short-ID checks and refuse startup on collision.
	proxyOn := &stubVLESSProxy{strictErr: errors.New("colliding short ID")}
	wOn := &tcpWorker{
		address: net.LocalHostIP,
		port:    freePort,
		proxy:   proxyOn,
		stream:  makeRealityStream(true),
		ctx:     context.Background(),
	}
	if err := wOn.Start(); err == nil {
		_ = wOn.Close()
		t.Fatal("expected Start() with EnableEchSplice=true to reject startup on short-ID collision")
	}
	if proxyOn.strictCalled != 1 {
		t.Fatalf("expected EnableStrictShortIDs to be called once, got %d", proxyOn.strictCalled)
	}
	if wOn.hub != nil {
		t.Fatal("expected failed Start() not to bind listening hub")
	}
}
