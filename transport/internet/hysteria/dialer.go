package hysteria

import (
	"context"
	gotls "crypto/tls"
	stderrors "errors"
	"net/http"
	"net/url"
	"reflect"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/net/cnc"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion"
	"github.com/xtls/xray-core/transport/internet/hysteria/congestion/bbr"
	"github.com/xtls/xray-core/transport/internet/stat"
	"github.com/xtls/xray-core/transport/internet/tls"
)

type client struct {
	lock         chan struct{}
	instance     *core.Instance
	forced       bool
	dest         net.Destination
	config       *Config
	tlsConfig    *gotls.Config
	socketConfig *internet.SocketConfig
	finalMask    *finalmask.FinalMask
	quicParams   *internet.QuicParams

	conn      *quic.Conn
	tr        *quic.Transport
	pktConn   net.PacketConn
	udpSM     *udpSessionManager
	earlyAuth *zeroRttAuthState
}

func (c *client) status() status {
	if c.conn == nil {
		return StatusNull
	}
	select {
	case <-c.conn.Context().Done():
		return StatusInactive
	default:
		return StatusActive
	}
}

func (c *client) close() {
	c.conn.CloseWithError(closeErrCodeOK, "")
	c.tr.Close()
	c.pktConn.Close()
	c.conn = nil
	c.tr = nil
	c.pktConn = nil
	c.udpSM = nil
	c.earlyAuth = nil
}

func (c *client) dial(ctx context.Context) error {
	if c.forced {
		return errors.New("client is closed")
	}

	switch c.status() {
	case StatusActive:
		return nil
	case StatusInactive:
		c.close()
	}

	quicParams := c.quicParams
	if quicParams == nil {
		quicParams = &internet.QuicParams{
			BbrProfile: string(bbr.ProfileStandard),
		}
	}

	quicConfig := &quic.Config{
		InitialStreamReceiveWindow:     quicParams.InitStreamReceiveWindow,
		MaxStreamReceiveWindow:         quicParams.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: quicParams.InitConnReceiveWindow,
		MaxConnectionReceiveWindow:     quicParams.MaxConnReceiveWindow,
		MaxIdleTimeout:                 time.Duration(quicParams.MaxIdleTimeout) * time.Second,
		KeepAlivePeriod:                time.Duration(quicParams.KeepAlivePeriod) * time.Second,
		DisablePathMTUDiscovery:        quicParams.DisablePathMtuDiscovery || (runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "darwin"),
		ChromeParrot:                   !quicParams.DisableChromeParrot && !c.config.EnableZeroRtt,
		EnableDatagrams:                true,
		MaxDatagramFrameSize:           MaxDatagramFrameSize,
		OmitMaxDatagramFrameSize:       true,
		DisablePathManager:             true,
	}
	if quicParams.InitStreamReceiveWindow == 0 {
		quicConfig.InitialStreamReceiveWindow = 8388608
	}
	if quicParams.MaxStreamReceiveWindow == 0 {
		quicConfig.MaxStreamReceiveWindow = 8388608
	}
	if quicParams.InitConnReceiveWindow == 0 {
		quicConfig.InitialConnectionReceiveWindow = 8388608 * 5 / 2
	}
	if quicParams.MaxConnReceiveWindow == 0 {
		quicConfig.MaxConnectionReceiveWindow = 8388608 * 5 / 2
	}
	if quicParams.MaxIdleTimeout == 0 {
		quicConfig.MaxIdleTimeout = 30 * time.Second
	}
	// if quicParams.KeepAlivePeriod == 0 {
	// 	quicConfig.KeepAlivePeriod = 10 * time.Second
	// }

	var pktConn net.PacketConn
	var udpAddr net.Addr
	if c.finalMask != nil {
		conn, err := c.finalMask.DialUDP(ctx, c.dest)
		if err != nil {
			return errors.New("failed to dial to dest").Base(err)
		}
		pktConn = conn.(*net.PacketConnWrapper).PacketConn
		udpAddr = conn.RemoteAddr()
	} else {
		conn, err := internet.DialSystem(ctx, c.dest, c.socketConfig)
		if err != nil {
			return errors.New("failed to dial to dest").Base(err)
		}
		switch c := conn.(type) {
		case *net.PacketConnWrapper:
			pktConn = c.PacketConn
			udpAddr = c.RemoteAddr()
		case *cnc.Connection:
			pktConn = &internet.FakePacketConn{Conn: c}
			udpAddr = &net.UDPAddr{IP: []byte{0, 0, 0, 0}}
		default:
			panic(reflect.TypeOf(c))
		}
	}

	tr := &quic.Transport{Conn: pktConn, DisableGSO: quicParams.DisableGSO}

	if quicConfig.ChromeParrot {
		tr.ConnectionIDGenerator = quic.ZeroLengthConnectionIDGenerator{}
		c.tlsConfig.GetCertificate = nil
	}

	req := &http.Request{
		Method: http.MethodPost,
		URL: &url.URL{
			Scheme: "https",
			Host:   URLHost,
			Path:   URLPath,
		},
		Header: http.Header{
			RequestHeaderAuth:   []string{c.config.Auth},
			CommonHeaderCCRX:    []string{strconv.FormatUint(quicParams.BrutalDown, 10)},
			CommonHeaderPadding: []string{AuthRequestPadding.String()},
		},
	}

	if c.config.EnableZeroRtt {
		return c.dialZeroRtt(ctx, tr, pktConn, udpAddr, quicConfig, quicParams, req)
	}

	var conn *quic.Conn
	rt := &http3.Transport{
		TLSClientConfig: c.tlsConfig,
		QUICConfig:      quicConfig,
		Dial: func(ctx context.Context, _ string, tlsCfg *gotls.Config, cfg *quic.Config) (*quic.Conn, error) {
			qc, err := tr.DialEarly(ctx, udpAddr, tlsCfg, cfg)
			if err != nil {
				return nil, err
			}
			conn = qc
			return qc, nil
		},
	}
	resp, err := rt.RoundTrip(req.WithContext(ctx))
	if err != nil {
		_ = rt.Close()
		if conn != nil {
			_ = conn.CloseWithError(closeErrCodeProtocolError, "")
		}
		_ = tr.Close()
		_ = pktConn.Close()
		return err
	}
	_ = resp.Body.Close()

	if resp.StatusCode != StatusAuthOK {
		_ = rt.Close()
		_ = conn.CloseWithError(closeErrCodeProtocolError, "")
		_ = tr.Close()
		_ = pktConn.Close()
		return errors.New("auth failed code ", resp.StatusCode)
	}

	// udp, _ := strconv.ParseBool(resp.Header.Get(ResponseHeaderUDPEnabled))
	down, _ := strconv.ParseUint(resp.Header.Get(CommonHeaderCCRX), 10, 64)
	errors.LogDebug(context.Background(), "ECHAccepted ", conn.ConnectionState().TLS.ECHAccepted)

	applyClientCongestion(conn, quicParams, down)

	c.pktConn = pktConn
	c.tr = tr
	c.conn = conn
	c.udpSM = &udpSessionManager{
		conn: conn,
		m:    make(map[uint32]*InterConn),
		next: 1,
	}
	go c.udpSM.run()

	return nil
}

func applyClientCongestion(conn *quic.Conn, quicParams *internet.QuicParams, down uint64) {
	switch quicParams.Congestion {
	case "reno":
	case "bbr":
		congestion.UseBBR(conn, bbr.Profile(quicParams.BbrProfile))
	case "", "brutal":
		if quicParams.BrutalUp == 0 || down == 0 {
			congestion.UseBBR(conn, bbr.Profile(quicParams.BbrProfile))
		} else {
			congestion.UseBrutal(conn, min(quicParams.BrutalUp, down), quicParams.BrutalDisableLossCompensation)
		}
	case "force-brutal":
		congestion.UseBrutal(conn, quicParams.BrutalUp, quicParams.BrutalDisableLossCompensation)
	default:
		panic(quicParams.Congestion)
	}
}

func (c *client) dialZeroRtt(ctx context.Context, tr *quic.Transport, pktConn net.PacketConn, udpAddr net.Addr, quicConfig *quic.Config, quicParams *internet.QuicParams, req *http.Request) error {
	tlsCfg := c.tlsConfig.Clone()
	tlsCfg.NextProtos = []string{http3.NextProtoH3}
	tlsCfg.SessionTicketsDisabled = false

	conn, err := tr.DialEarly(ctx, udpAddr, tlsCfg, quicConfig)
	if err != nil {
		_ = tr.Close()
		_ = pktConn.Close()
		return err
	}

	cleanup := func() {
		_ = conn.CloseWithError(closeErrCodeProtocolError, "")
		_ = tr.Close()
		_ = pktConn.Close()
	}

	h3t := &http3.Transport{
		TLSClientConfig: tlsCfg,
		QUICConfig:      quicConfig,
	}

	sendAuth := func(authCtx context.Context, h3Conn *http3.ClientConn) (*http3.RequestStream, error) {
		reqStream, err := h3Conn.OpenRequestStream(authCtx)
		if err != nil {
			return nil, err
		}
		if err := reqStream.SendRequestHeader(req); err != nil {
			return nil, err
		}
		if err := reqStream.Close(); err != nil {
			return nil, err
		}
		return reqStream, nil
	}

	wasEarly := false
	select {
	case <-conn.HandshakeComplete():
	default:
		wasEarly = true
	}

	h3Conn := h3t.NewClientConn(conn)
	reqStream, err := sendAuth(ctx, h3Conn)
	if stderrors.Is(err, quic.Err0RTTRejected) {
		conn, err = conn.NextConnection(ctx)
		if err == nil {
			wasEarly = false
			h3Conn = h3t.NewClientConn(conn)
			reqStream, err = sendAuth(ctx, h3Conn)
		}
	}
	if err != nil {
		cleanup()
		return err
	}

	if !wasEarly {
		resp, err := reqStream.ReadResponse()
		if err != nil {
			cleanup()
			return err
		}
		_ = resp.Body.Close()
		if resp.StatusCode != StatusAuthOK {
			cleanup()
			return errors.New("auth failed code ", resp.StatusCode)
		}
		down, _ := strconv.ParseUint(resp.Header.Get(CommonHeaderCCRX), 10, 64)
		errors.LogDebug(context.Background(), "ECHAccepted ", conn.ConnectionState().TLS.ECHAccepted)
		applyClientCongestion(conn, quicParams, down)
	}

	var authState *zeroRttAuthState
	if wasEarly {
		authState = newZeroRttAuthState(conn)
	}

	c.pktConn = pktConn
	c.tr = tr
	c.conn = conn
	c.earlyAuth = authState
	c.udpSM = &udpSessionManager{
		conn: conn,
		m:    make(map[uint32]*InterConn),
		next: 1,
	}
	go c.udpSM.run()

	if wasEarly {
		go func(qconn *quic.Conn, rs *http3.RequestStream, state *zeroRttAuthState) {
			var resp *http.Response
			var err error
			select {
			case <-qconn.HandshakeComplete():
			case <-qconn.Context().Done():
				err = context.Cause(qconn.Context())
			}
			if err == nil {
				if qconn.ConnectionState().Used0RTT {
					resp, err = rs.ReadResponse()
				} else {
					retryCtx, cancel := context.WithTimeout(qconn.Context(), 15*time.Second)
					defer cancel()
					qconn, err = qconn.NextConnection(retryCtx)
					if err == nil {
						rs, err = sendAuth(retryCtx, h3t.NewClientConn(qconn))
					}
					if err == nil {
						resp, err = rs.ReadResponse()
					}
				}
			}
			if err != nil {
				errors.LogDebugInner(context.Background(), err, "hysteria 0-RTT auth failed")
				state.finish(err)
				_ = qconn.CloseWithError(closeErrCodeProtocolError, "")
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode != StatusAuthOK {
				authErr := errors.New("auth failed code ", resp.StatusCode)
				errors.LogDebug(context.Background(), "hysteria 0-RTT auth failed code ", resp.StatusCode)
				state.finish(authErr)
				_ = qconn.CloseWithError(closeErrCodeProtocolError, "")
				return
			}
			down, _ := strconv.ParseUint(resp.Header.Get(CommonHeaderCCRX), 10, 64)
			errors.LogDebug(context.Background(), "ECHAccepted ", qconn.ConnectionState().TLS.ECHAccepted)
			applyClientCongestion(qconn, quicParams, down)
			state.finish(nil)
		}(conn, reqStream, authState)
	}

	return nil
}

func (c *client) unlock() {
	<-c.lock
}

func (c *client) tcp(ctx context.Context) (stat.Connection, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case c.lock <- struct{}{}:
		defer c.unlock()
	}

	err := c.dial(ctx)
	if err != nil {
		return nil, err
	}

	stream, err := c.conn.OpenStream()
	if err != nil && stderrors.Is(err, quic.Err0RTTRejected) && c.earlyAuth != nil {
		select {
		case <-c.earlyAuth.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if c.earlyAuth.err != nil {
			return nil, c.earlyAuth.err
		}
		stream, err = c.conn.OpenStream()
	}
	if err != nil {
		return nil, err
	}

	var earlyAuth *zeroRttAuthState
	if !c.earlyAuth.isDone() {
		earlyAuth = c.earlyAuth
	}

	return &interConn{
		stream:    stream,
		local:     c.conn.LocalAddr(),
		remote:    c.conn.RemoteAddr(),
		client:    true,
		lock:      make(chan struct{}, 1),
		earlyAuth: earlyAuth,
	}, nil
}

func (c *client) udp(ctx context.Context) (stat.Connection, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case c.lock <- struct{}{}:
		defer c.unlock()
	}

	err := c.dial(ctx)
	if err != nil {
		return nil, err
	}

	if c.earlyAuth != nil && !c.earlyAuth.isDone() {
		select {
		case <-c.earlyAuth.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		if c.earlyAuth.err != nil {
			return nil, c.earlyAuth.err
		}
	}

	return c.udpSM.udp()
}

func (c *client) clean(force bool) {
	c.lock <- struct{}{}
	if force {
		c.forced = true
	}
	if status := c.status(); force && status != StatusNull || status == StatusInactive {
		c.close()
	}
	c.unlock()
}

type dialerConf struct {
	net.Destination
	*internet.MemoryStreamConfig
}

type clientManager struct {
	sync.RWMutex
	m map[dialerConf]*client
}

func (m *clientManager) clean() {
	ticker := time.NewTicker(idleCleanupInterval)
	for range ticker.C {
		m.RLock()
		entries := make(map[dialerConf]*client, len(m.m))
		for k, c := range m.m {
			entries[k] = c
		}
		m.RUnlock()
		for k, c := range entries {
			force := c.instance != nil && !c.instance.IsRunning()
			c.clean(force)
			if force {
				m.Lock()
				delete(m.m, k)
				m.Unlock()
			}
		}
	}
}

var (
	manager     *clientManager
	initmanager sync.Once
)

func Dial(ctx context.Context, dest net.Destination, streamSettings *internet.MemoryStreamConfig) (stat.Connection, error) {
	tlsConfig := tls.ConfigFromStreamSettings(streamSettings)
	if tlsConfig == nil {
		return nil, errors.New("tls config is nil")
	}

	datagram := DatagramFromContext(ctx)
	dest.Network = net.Network_UDP

	initmanager.Do(func() {
		manager = &clientManager{
			m: make(map[dialerConf]*client),
		}
		go manager.clean()
	})

	dialerConfKey := dialerConf{dest, streamSettings}

	manager.RLock()
	c := manager.m[dialerConfKey]
	manager.RUnlock()

	if c == nil {
		manager.Lock()
		c = manager.m[dialerConfKey]
		if c == nil {
			c = &client{
				lock:         make(chan struct{}, 1),
				instance:     core.FromContext(ctx),
				dest:         dest,
				config:       streamSettings.ProtocolSettings.(*Config),
				tlsConfig:    tlsConfig.GetTLSConfig(tls.WithDestination(dest)),
				socketConfig: streamSettings.SocketSettings,
				finalMask:    streamSettings.FinalMask,
				quicParams:   streamSettings.QuicParams,
			}
			manager.m[dialerConfKey] = c
		}
		manager.Unlock()
	}

	if datagram {
		return c.udp(ctx)
	}
	return c.tcp(ctx)
}

func init() {
	common.Must(internet.RegisterTransportDialer(protocolName, Dial))
}
