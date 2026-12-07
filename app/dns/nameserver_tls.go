package dns

import (
	"context"
	"crypto/tls"
	"net/url"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// NewTLSLocalNameServer creates a direct DNS-over-TLS client (RFC 7858).
// A serverName query parameter can specify the certificate name for an IP endpoint.
func NewTLSLocalNameServer(endpoint *url.URL, disableCache bool, serveStale bool, serveExpiredTTL uint32, clientIP net.IP) (*TCPNameServer, error) {
	params, err := url.ParseQuery(endpoint.RawQuery)
	if err != nil {
		return nil, err
	}
	if endpoint.Hostname() == "" || endpoint.User != nil || endpoint.Path != "" || endpoint.Fragment != "" {
		return nil, errors.New("invalid DNS-over-TLS endpoint: expected host and optional port")
	}
	serverName := endpoint.Hostname()
	if len(params) != 0 {
		names := params["serverName"]
		if len(params) != 1 || len(names) != 1 || names[0] == "" {
			return nil, errors.New("invalid DNS-over-TLS parameters: expected one non-empty serverName")
		}
		serverName = names[0]
	}

	s, err := baseTCPNameServer(endpoint, "DOTL", 853, disableCache, serveStale, serveExpiredTTL, clientIP)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12}
	s.dial = func(ctx context.Context) (net.Conn, error) {
		raw, err := internet.DialSystem(ctx, *s.destination, nil)
		if err != nil {
			return nil, err
		}
		if deadline, ok := ctx.Deadline(); ok {
			if err := raw.SetDeadline(deadline); err != nil {
				raw.Close()
				return nil, err
			}
		}
		conn := tls.Client(raw, config)
		if err := conn.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		return conn, nil
	}

	errors.LogInfo(context.Background(), "DNS: created Local TLS client for ", endpoint.String())
	return s, nil
}
