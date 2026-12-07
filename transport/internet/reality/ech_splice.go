package reality

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	stdnet "net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	goreality "github.com/xtls/reality"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	xrayerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const (
	echPayloadVersion = 2

	echTypeOuter     = 0x00
	echKDFHKDFSHA256 = 0x0001
	echAEADAES128GCM = 0x0001
	echExtHeaderLen  = 42 // type(1) + kdf(2) + aead(2) + cfgID(1) + encLen(2) + enc(32) + payloadLen(2)
	echMinPayloadLen = 144

	echAtypIPv4   = 1
	echAtypDomain = 2
	echAtypIPv6   = 3

	extServerName        = 0x0000
	extPadding           = 0x0015
	extPreSharedKey      = 0x0029
	extEarlyData         = 0x002a
	extSupportedVersions = 0x002b
	extECH               = 0xfe0d

	defaultSpliceSkew   = 60 * time.Second
	minSpliceSkew       = 5 * time.Second
	maxProbeClientHello = 16384
	maxProbeServerHello = 16384 + 5
	nonTLS13CacheTTL    = 10 * time.Minute
	maxNonTLS13Entries  = 4096
	numReplayShards     = 64
	maxReplayPerShard   = 8192

	probeClientHelloTimeout = 2 * time.Second
	probeServerHelloTimeout = 6 * time.Second
)

var (
	errECHTimestampSkew   = errors.New("ECH timestamp out of window")
	errECHReplayCacheFull = errors.New("ECH replay cache shard full")
	errECHReplayDetected  = errors.New("replayed ECH ephemeral key")
)

// RFC 8446 Section 4.1.3 HelloRetryRequest sentinel random.
var hrrMagicRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11,
	0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E,
	0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

func isGREASE(v uint16) bool {
	return (v&0x0f0f) == 0x0a0a && (v>>8) == (v&0xff)
}

func deriveECHSalt(secret string) [32]byte {
	return sha256.Sum256([]byte("xray-reality-ech-splice-v2:" + secret))
}

func deriveECHAEAD(shared, salt []byte, ephPub, serverPub []byte, cfgID byte) (cipher.AEAD, []byte, error) {
	info := make([]byte, 0, 31+32+32+1)
	info = append(info, "xray-reality-ech-splice-v2-aead"...)
	info = append(info, ephPub...)
	info = append(info, serverPub...)
	info = append(info, cfgID)

	keyMaterial, err := hkdf.Key(sha256.New, shared, salt, string(info), 28)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(keyMaterial[:16])
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	return aead, keyMaterial[16:28], nil
}

func buildECHOuterAAD(rawRecord []byte, echExtDataOffset, payloadLen int) ([]byte, error) {
	start := echExtDataOffset + echExtHeaderLen
	end := start + payloadLen
	if echExtDataOffset < 0 || payloadLen < 0 || end > len(rawRecord) {
		return nil, errors.New("ECH payload bounds out of range")
	}
	aad := make([]byte, len(rawRecord))
	copy(aad, rawRecord)
	for i := start; i < end; i++ {
		aad[i] = 0
	}
	return aad, nil
}

// SpliceTarget describes the decoded destination embedded in ECH metadata.
type SpliceTarget struct {
	AddrType byte
	IP       netip.Addr
	Domain   string
	Port     uint16
}

// Destination converts SpliceTarget into Xray net.Destination.
func (t SpliceTarget) Destination() (net.Destination, error) {
	if t.Port == 0 {
		return net.Destination{}, errors.New("invalid ECH-Splice port 0")
	}
	switch t.AddrType {
	case echAtypIPv4:
		if !t.IP.Is4() {
			return net.Destination{}, errors.New("invalid IPv4 address")
		}
		return net.TCPDestination(net.IPAddress(t.IP.AsSlice()), net.Port(t.Port)), nil
	case echAtypIPv6:
		if !t.IP.Is6() {
			return net.Destination{}, errors.New("invalid IPv6 address")
		}
		return net.TCPDestination(net.IPAddress(t.IP.AsSlice()), net.Port(t.Port)), nil
	case echAtypDomain:
		if t.Domain == "" || len(t.Domain) > 255 {
			return net.Destination{}, errors.New("invalid ECH-Splice domain")
		}
		return net.TCPDestination(net.ParseAddress(t.Domain), net.Port(t.Port)), nil
	default:
		return net.Destination{}, fmt.Errorf("unknown ECH-Splice address type %d", t.AddrType)
	}
}

// SpliceDialFunc dials an outbound stream for a decoded ECH-Splice destination.
// Retained primarily for lightweight handler unit tests.
type SpliceDialFunc func(ctx context.Context, dest net.Destination) (io.ReadWriteCloser, error)

// SpliceDispatchFunc dispatches an authenticated ECH-Splice session through Xray's dispatcher
// so outbound routing, freedom SSRF protection, stats, and downlink splice(2) apply.
type SpliceDispatchFunc func(
	dest net.Destination,
	rawConn net.Conn,
	makeLink func(statConn net.Conn, cancel context.CancelFunc) (*session.Inbound, *transport.Link, func()),
) error

// SpliceTargetFromDestination converts a TCP net.Destination into a validated SpliceTarget,
// rejecting invalid ports and forbidden/FakeIP addresses.
func SpliceTargetFromDestination(dest net.Destination) (SpliceTarget, error) {
	if !dest.IsValid() || dest.Address == nil || dest.Port == 0 {
		return SpliceTarget{}, errors.New("invalid ECH-Splice destination")
	}
	var target SpliceTarget
	switch {
	case dest.Address.Family().IsDomain():
		target = SpliceTarget{
			AddrType: echAtypDomain,
			Domain:   dest.Address.Domain(),
			Port:     uint16(dest.Port),
		}
	case dest.Address.Family().IsIP():
		addr, ok := netip.AddrFromSlice(dest.Address.IP())
		if !ok {
			return SpliceTarget{}, errors.New("invalid IP address")
		}
		addr = addr.Unmap()
		if addr.Is4() {
			target = SpliceTarget{AddrType: echAtypIPv4, IP: addr, Port: uint16(dest.Port)}
		} else {
			target = SpliceTarget{AddrType: echAtypIPv6, IP: addr, Port: uint16(dest.Port)}
		}
	default:
		return SpliceTarget{}, errors.New("unsupported ECH-Splice address family")
	}
	if err := validateTargetHost(target); err != nil {
		return SpliceTarget{}, err
	}
	return target, nil
}

type spliceDialerContextKey struct{}
type spliceDispatcherContextKey struct{}
type skipClientHandshakeContextKey struct{}

// ContextWithSkipClientHandshake instructs the TCP transport dialer to skip the REALITY
// client TLS handshake (and header obfuscation) so an outer client can attempt ECH-Splice.
func ContextWithSkipClientHandshake(ctx context.Context) context.Context {
	return context.WithValue(ctx, skipClientHandshakeContextKey{}, true)
}

// SkipClientHandshakeFromContext reports whether REALITY client handshake should be skipped.
func SkipClientHandshakeFromContext(ctx context.Context) bool {
	v, _ := ctx.Value(skipClientHandshakeContextKey{}).(bool)
	return v
}

// ContextWithSpliceDialer attaches a SpliceDialFunc to ctx.
func ContextWithSpliceDialer(ctx context.Context, fn SpliceDialFunc) context.Context {
	return context.WithValue(ctx, spliceDialerContextKey{}, fn)
}

// SpliceDialerFromContext extracts a SpliceDialFunc from ctx if present.
func SpliceDialerFromContext(ctx context.Context) SpliceDialFunc {
	if fn, ok := ctx.Value(spliceDialerContextKey{}).(SpliceDialFunc); ok {
		return fn
	}
	return nil
}

// ContextWithSpliceDispatcher attaches a SpliceDispatchFunc to ctx.
func ContextWithSpliceDispatcher(ctx context.Context, fn SpliceDispatchFunc) context.Context {
	return context.WithValue(ctx, spliceDispatcherContextKey{}, fn)
}

// SpliceDispatcherFromContext extracts a SpliceDispatchFunc from ctx if present.
func SpliceDispatcherFromContext(ctx context.Context) SpliceDispatchFunc {
	if fn, ok := ctx.Value(spliceDispatcherContextKey{}).(SpliceDispatchFunc); ok {
		return fn
	}
	return nil
}

type nonTLS13Key struct {
	addr string
	port uint16
}

type nonTLS13CacheStore struct {
	mu      sync.RWMutex
	entries map[nonTLS13Key]time.Time
}

var globalNonTLS13Cache = &nonTLS13CacheStore{
	entries: make(map[nonTLS13Key]time.Time),
}

func makeNonTLS13Key(dest net.Destination) nonTLS13Key {
	var host string
	if dest.Address != nil {
		if dest.Address.Family().IsDomain() {
			host = strings.ToLower(strings.TrimSuffix(dest.Address.Domain(), "."))
		} else {
			host = dest.Address.String()
		}
	}
	return nonTLS13Key{addr: host, port: uint16(dest.Port)}
}

// MarkNonTLS13Target records a target confirmed to send a non-TLS1.3 ServerHello/Alert during splice.
func MarkNonTLS13Target(dest net.Destination) {
	if !dest.IsValid() || dest.Address == nil {
		return
	}
	key := makeNonTLS13Key(dest)
	now := time.Now()
	globalNonTLS13Cache.mu.Lock()
	defer globalNonTLS13Cache.mu.Unlock()
	if len(globalNonTLS13Cache.entries) >= maxNonTLS13Entries {
		for k, exp := range globalNonTLS13Cache.entries {
			if !now.Before(exp) {
				delete(globalNonTLS13Cache.entries, k)
			}
		}
		if len(globalNonTLS13Cache.entries) >= maxNonTLS13Entries {
			for k := range globalNonTLS13Cache.entries {
				delete(globalNonTLS13Cache.entries, k)
				if len(globalNonTLS13Cache.entries) < maxNonTLS13Entries {
					break
				}
			}
		}
	}
	globalNonTLS13Cache.entries[key] = now.Add(nonTLS13CacheTTL)
}

// IsNonTLS13Target checks whether a target was recently marked as non-TLS1.3.
func IsNonTLS13Target(dest net.Destination) bool {
	if !dest.IsValid() || dest.Address == nil {
		return false
	}
	key := makeNonTLS13Key(dest)
	now := time.Now()

	globalNonTLS13Cache.mu.RLock()
	exp, ok := globalNonTLS13Cache.entries[key]
	globalNonTLS13Cache.mu.RUnlock()
	if !ok {
		return false
	}
	if !now.Before(exp) {
		globalNonTLS13Cache.mu.Lock()
		if curExp, stillOk := globalNonTLS13Cache.entries[key]; stillOk && !now.Before(curExp) {
			delete(globalNonTLS13Cache.entries, key)
		}
		globalNonTLS13Cache.mu.Unlock()
		return false
	}
	return true
}

type replayShard struct {
	mu       sync.Mutex
	genStart time.Time
	curr     map[[32]byte]time.Time
	prev     map[[32]byte]time.Time
}

type shardedReplayCache struct {
	shards [numReplayShards]replayShard
}

func newShardedReplayCache(now time.Time) *shardedReplayCache {
	c := &shardedReplayCache{}
	for i := range c.shards {
		c.shards[i].genStart = now
		c.shards[i].curr = make(map[[32]byte]time.Time)
		c.shards[i].prev = make(map[[32]byte]time.Time)
	}
	return c
}

type replayResult uint8

const (
	replayOK replayResult = iota
	replayDuplicate
	replayFull
)

// seenOrInsert returns replayDuplicate if eph was already seen, or replayFull if the shard is full.
func (c *shardedReplayCache) seenOrInsert(eph [32]byte, now time.Time, skew time.Duration) replayResult {
	s := &c.shards[eph[0]&(numReplayShards-1)]
	s.mu.Lock()
	defer s.mu.Unlock()

	rotateWindow := skew
	if rotateWindow < 10*time.Second {
		rotateWindow = 10 * time.Second
	}
	if now.Sub(s.genStart) >= rotateWindow {
		s.prev = s.curr
		s.curr = make(map[[32]byte]time.Time)
		s.genStart = now
	}

	if exp, ok := s.curr[eph]; ok && now.Before(exp) {
		return replayDuplicate
	}
	if exp, ok := s.prev[eph]; ok && now.Before(exp) {
		return replayDuplicate
	}
	if len(s.curr) >= maxReplayPerShard {
		// Evict expired entries from curr before failing closed.
		for k, exp := range s.curr {
			if !now.Before(exp) {
				delete(s.curr, k)
			}
		}
		if len(s.curr) >= maxReplayPerShard {
			return replayFull
		}
	}
	s.curr[eph] = now.Add(2 * rotateWindow)
	return replayOK
}

type tlsExtension struct {
	typ  uint16
	data []byte
}

type parsedClientHello struct {
	recordVer        [2]byte
	legacyVer        [2]byte
	random           [32]byte
	sessionID        []byte
	cipherSuites     []byte
	compression      []byte
	extensions       []tlsExtension
	sni              string
	sniExtIdx        int
	echExtIdx        int
	echExtDataOffset int // offset of extECH.data within the parsed ClientHello record
	offersTLS13      bool
	hasPreSharedKey  bool
	hasEarlyData     bool
}

func parseClientHello(record []byte) (*parsedClientHello, error) {
	if len(record) < 5 {
		return nil, errors.New("short TLS record")
	}
	if record[0] != 0x16 {
		return nil, errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if len(record) != 5+recLen || recLen < 4 {
		return nil, errors.New("truncated TLS handshake record")
	}
	hs := record[5:]
	if hs[0] != 0x01 {
		return nil, errors.New("not a ClientHello handshake message")
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen != len(hs) {
		return nil, errors.New("ClientHello length mismatch")
	}
	body := hs[4:]
	if len(body) < 34 {
		return nil, errors.New("short ClientHello body")
	}
	ch := &parsedClientHello{
		recordVer:        [2]byte{record[1], record[2]},
		legacyVer:        [2]byte{body[0], body[1]},
		sniExtIdx:        -1,
		echExtIdx:        -1,
		echExtDataOffset: -1,
	}
	copy(ch.random[:], body[2:34])
	pos := 34

	if pos >= len(body) {
		return nil, errors.New("missing session ID length")
	}
	sidLen := int(body[pos])
	pos++
	if pos+sidLen > len(body) {
		return nil, errors.New("truncated session ID")
	}
	ch.sessionID = body[pos : pos+sidLen]
	pos += sidLen

	if pos+2 > len(body) {
		return nil, errors.New("missing cipher suites length")
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen < 2 || csLen%2 != 0 || pos+csLen > len(body) {
		return nil, errors.New("invalid cipher suites")
	}
	ch.cipherSuites = body[pos : pos+csLen]
	pos += csLen

	if pos >= len(body) {
		return nil, errors.New("missing compression methods length")
	}
	compLen := int(body[pos])
	pos++
	if compLen < 1 || pos+compLen > len(body) {
		return nil, errors.New("invalid compression methods")
	}
	ch.compression = body[pos : pos+compLen]
	pos += compLen

	if pos == len(body) {
		return ch, nil
	}
	if pos+2 > len(body) {
		return nil, errors.New("missing extensions length")
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotalLen != len(body) {
		return nil, errors.New("extensions length mismatch")
	}

	// body starts at record[9].
	const bodyBaseOffset = 9
	end := pos + extTotalLen
	for pos < end {
		if pos+4 > end {
			return nil, errors.New("truncated extension header")
		}
		typ := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return nil, errors.New("truncated extension data")
		}
		dataOffset := bodyBaseOffset + pos
		data := body[pos : pos+extLen]
		pos += extLen

		idx := len(ch.extensions)
		ch.extensions = append(ch.extensions, tlsExtension{typ: typ, data: data})

		switch typ {
		case extServerName:
			if ch.sniExtIdx != -1 {
				return nil, errors.New("duplicate SNI extension")
			}
			ch.sniExtIdx = idx
			sni, err := parseSNIExtension(data)
			if err != nil {
				return nil, err
			}
			ch.sni = sni
		case extECH:
			if ch.echExtIdx != -1 {
				return nil, errors.New("duplicate ECH extension")
			}
			ch.echExtIdx = idx
			ch.echExtDataOffset = dataOffset
		case extSupportedVersions:
			if parseSupportedVersionsTLS13(data) {
				ch.offersTLS13 = true
			}
		case extPreSharedKey:
			ch.hasPreSharedKey = true
		case extEarlyData:
			ch.hasEarlyData = true
		}
	}
	return ch, nil
}

func (ch *parsedClientHello) serializeWithECHOffset() ([]byte, int, error) {
	extLen := 0
	for _, ext := range ch.extensions {
		extLen += 4 + len(ext.data)
	}
	bodyLen := 2 + 32 + 1 + len(ch.sessionID) + 2 + len(ch.cipherSuites) + 1 + len(ch.compression) + 2 + extLen
	recLen := 4 + bodyLen
	if recLen > 16384 {
		return nil, -1, errors.New("ClientHello too large for single TLS record")
	}
	out := make([]byte, 5+recLen)
	out[0] = 0x16
	out[1] = ch.recordVer[0]
	out[2] = ch.recordVer[1]
	binary.BigEndian.PutUint16(out[3:5], uint16(recLen))

	out[5] = 0x01
	out[6] = byte(bodyLen >> 16)
	out[7] = byte(bodyLen >> 8)
	out[8] = byte(bodyLen)

	pos := 9
	out[pos] = ch.legacyVer[0]
	out[pos+1] = ch.legacyVer[1]
	pos += 2
	copy(out[pos:pos+32], ch.random[:])
	pos += 32
	out[pos] = byte(len(ch.sessionID))
	pos++
	copy(out[pos:], ch.sessionID)
	pos += len(ch.sessionID)

	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(len(ch.cipherSuites)))
	pos += 2
	copy(out[pos:], ch.cipherSuites)
	pos += len(ch.cipherSuites)

	out[pos] = byte(len(ch.compression))
	pos++
	copy(out[pos:], ch.compression)
	pos += len(ch.compression)

	binary.BigEndian.PutUint16(out[pos:pos+2], uint16(extLen))
	pos += 2
	echDataOffset := -1
	for _, ext := range ch.extensions {
		binary.BigEndian.PutUint16(out[pos:pos+2], ext.typ)
		binary.BigEndian.PutUint16(out[pos+2:pos+4], uint16(len(ext.data)))
		pos += 4
		if ext.typ == extECH && echDataOffset < 0 {
			echDataOffset = pos
		}
		copy(out[pos:], ext.data)
		pos += len(ext.data)
	}
	return out, echDataOffset, nil
}

func (ch *parsedClientHello) serialize() ([]byte, error) {
	out, _, err := ch.serializeWithECHOffset()
	return out, err
}

func parseSNIExtension(data []byte) (string, error) {
	if len(data) < 2 {
		return "", errors.New("short SNI extension")
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen == 0 || 2+listLen != len(data) {
		return "", errors.New("SNI list length mismatch")
	}
	pos := 2
	var host string
	var hasHostName bool
	for pos < len(data) {
		if pos+3 > len(data) {
			return "", errors.New("truncated SNI entry")
		}
		nameType := data[pos]
		nameLen := int(binary.BigEndian.Uint16(data[pos+1 : pos+3]))
		pos += 3
		if pos+nameLen > len(data) {
			return "", errors.New("truncated SNI hostname")
		}
		if nameType == 0 {
			if hasHostName || nameLen == 0 {
				return "", errors.New("invalid or duplicate SNI hostname")
			}
			hasHostName = true
			host = string(data[pos : pos+nameLen])
		}
		pos += nameLen
	}
	if !hasHostName || host == "" {
		return "", errors.New("missing SNI hostname")
	}
	return host, nil
}

func encodeSNIExtension(host string) []byte {
	nameLen := len(host)
	listLen := 3 + nameLen
	out := make([]byte, 2+listLen)
	binary.BigEndian.PutUint16(out[0:2], uint16(listLen))
	out[2] = 0
	binary.BigEndian.PutUint16(out[3:5], uint16(nameLen))
	copy(out[5:], host)
	return out
}

func parseSupportedVersionsTLS13(data []byte) bool {
	if len(data) < 3 {
		return false
	}
	vecLen := int(data[0])
	if 1+vecLen != len(data) || vecLen%2 != 0 {
		return false
	}
	for i := 1; i+1 < len(data); i += 2 {
		if data[i] == 0x03 && data[i+1] == 0x04 {
			return true
		}
	}
	return false
}

var (
	prefixFakeIPv4  = netip.MustParsePrefix("198.18.0.0/15")
	prefixFakeIPv6  = netip.MustParsePrefix("fc00::/7")
	prefixXrayFake6 = netip.MustParsePrefix("2001:2::/48")
)

func isForbiddenTargetIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Is4In6() || addr.Zone() != "" {
		return true
	}
	addr = addr.Unmap().WithZone("")
	if addr.IsUnspecified() || addr.IsMulticast() {
		return true
	}
	return prefixFakeIPv4.Contains(addr) || prefixFakeIPv6.Contains(addr) || prefixXrayFake6.Contains(addr)
}

func validateCoverSNI(coverSNI string) error {
	if len(coverSNI) == 0 || len(coverSNI) > 255 {
		return errors.New("invalid cover SNI length")
	}
	if strings.ContainsAny(coverSNI, "\r\n\t /\\[]%") {
		return errors.New("invalid characters in cover SNI")
	}
	if _, err := netip.ParseAddr(coverSNI); err == nil {
		return errors.New("cover SNI must not be an IP literal")
	}
	return nil
}

func validateTargetHost(target SpliceTarget) error {
	if target.Port == 0 {
		return errors.New("invalid ECH-Splice port 0")
	}
	switch target.AddrType {
	case echAtypIPv4:
		if !target.IP.Is4() || target.IP.Is4In6() || target.IP.Zone() != "" || isForbiddenTargetIP(target.IP) {
			return fmt.Errorf("disallowed ECH-Splice target IP %v", target.IP)
		}
	case echAtypIPv6:
		if !target.IP.Is6() || target.IP.Is4In6() || target.IP.Zone() != "" || isForbiddenTargetIP(target.IP) {
			return fmt.Errorf("disallowed ECH-Splice target IP %v", target.IP)
		}
	case echAtypDomain:
		if len(target.Domain) == 0 || len(target.Domain) > 255 {
			return errors.New("invalid ECH-Splice domain length")
		}
		if strings.ContainsAny(target.Domain, "\r\n\t /\\[]%") {
			return errors.New("invalid characters in ECH-Splice domain")
		}
		norm := strings.ToLower(strings.TrimSuffix(target.Domain, "."))
		if norm == "v1.mux.cool" || norm == "v1.rvs.cool" {
			return fmt.Errorf("disallowed internal ECH-Splice domain %q", target.Domain)
		}
		if addr, err := netip.ParseAddr(target.Domain); err == nil && isForbiddenTargetIP(addr) {
			return fmt.Errorf("disallowed ECH-Splice target IP string %q", target.Domain)
		}
	default:
		return fmt.Errorf("invalid ECH-Splice address type %d", target.AddrType)
	}
	return nil
}

func findSyntheticSNIInsertIdx(exts []tlsExtension) int {
	for i, ext := range exts {
		if !isGREASE(ext.typ) {
			return i
		}
	}
	return len(exts)
}

func findECHInsertIdx(exts []tlsExtension, sniIdx int) int {
	insertIdx := len(exts)
	for insertIdx > 0 {
		typ := exts[insertIdx-1].typ
		if typ == extPadding || typ == extPreSharedKey || isGREASE(typ) {
			insertIdx--
			continue
		}
		break
	}
	if sniIdx >= 0 && insertIdx <= sniIdx {
		insertIdx = sniIdx + 1
	}
	return insertIdx
}

func computeRFC9849CTLen(rawPTLen int) int {
	targetCT := rawPTLen + 16
	if targetCT < echMinPayloadLen {
		targetCT = echMinPayloadLen
	}
	if rem := (targetCT - 16) % 32; rem != 0 {
		targetCT += 32 - rem
	}
	return targetCT
}

// MaskECHClientHello rewrites a TLS 1.3 ClientHello with a Wire v2 RFC-9849 ECH-Splice payload
// and an outer cover SNI, binding the full outer ClientHello (with zeroed ECH payload) as AAD.
func MaskECHClientHello(orig []byte, serverPub *ecdh.PublicKey, secret, coverSNI string, target SpliceTarget, now time.Time) ([]byte, error) {
	if serverPub == nil || secret == "" {
		return nil, errors.New("invalid ECH-Splice mask parameters")
	}
	if err := validateCoverSNI(coverSNI); err != nil {
		return nil, err
	}
	if err := validateTargetHost(target); err != nil {
		return nil, err
	}

	ch, err := parseClientHello(orig)
	if err != nil {
		return nil, err
	}
	if !ch.offersTLS13 {
		return nil, errors.New("ClientHello does not offer TLS 1.3")
	}

	var origSNI []byte
	origSNIIdx := int16(ch.sniExtIdx)
	if ch.sniExtIdx >= 0 {
		origSNI = ch.extensions[ch.sniExtIdx].data
		if len(origSNI) == 0 {
			return nil, errors.New("original SNI extension is empty")
		}
	}

	hadOrigECH := byte(0)
	var origECH []byte
	if ch.echExtIdx >= 0 {
		hadOrigECH = 1
		origECH = ch.extensions[ch.echExtIdx].data
	}

	pt := make([]byte, 0, 128)
	pt = append(pt, echPayloadVersion)
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], uint64(now.UnixMilli()))
	pt = append(pt, tsBuf[:]...)
	pt = append(pt, target.AddrType)
	switch target.AddrType {
	case echAtypIPv4:
		ip4 := target.IP.As4()
		pt = append(pt, ip4[:]...)
	case echAtypIPv6:
		ip6 := target.IP.As16()
		pt = append(pt, ip6[:]...)
	case echAtypDomain:
		pt = append(pt, byte(len(target.Domain)))
		pt = append(pt, target.Domain...)
	}
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], target.Port)
	pt = append(pt, u16[:]...)
	binary.BigEndian.PutUint16(u16[:], uint16(origSNIIdx))
	pt = append(pt, u16[:]...)
	binary.BigEndian.PutUint16(u16[:], uint16(len(origSNI)))
	pt = append(pt, u16[:]...)
	pt = append(pt, origSNI...)
	pt = append(pt, hadOrigECH)
	binary.BigEndian.PutUint16(u16[:], uint16(len(origECH)))
	pt = append(pt, u16[:]...)
	pt = append(pt, origECH...)

	targetCTLen := computeRFC9849CTLen(len(pt) + 2)
	padLen := (targetCTLen - 16) - (len(pt) + 2)
	if padLen > 0 {
		pt = append(pt, make([]byte, padLen)...)
	}
	binary.BigEndian.PutUint16(u16[:], uint16(padLen))
	pt = append(pt, u16[:]...)

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ephPubBytes := ephPriv.PublicKey().Bytes()
	shared, err := ephPriv.ECDH(serverPub)
	if err != nil {
		return nil, err
	}

	var cfgIDBuf [1]byte
	if _, err := rand.Read(cfgIDBuf[:]); err != nil {
		return nil, err
	}
	cfgID := cfgIDBuf[0]

	salt := deriveECHSalt(secret)
	aead, nonce, err := deriveECHAEAD(shared, salt[:], ephPubBytes, serverPub.Bytes(), cfgID)
	if err != nil {
		return nil, err
	}

	outerSNIData := encodeSNIExtension(coverSNI)
	effectiveSNIIdx := ch.sniExtIdx
	if ch.sniExtIdx >= 0 {
		ch.extensions[ch.sniExtIdx].data = outerSNIData
	} else {
		insertAt := findSyntheticSNIInsertIdx(ch.extensions)
		updated := make([]tlsExtension, 0, len(ch.extensions)+1)
		updated = append(updated, ch.extensions[:insertAt]...)
		updated = append(updated, tlsExtension{typ: extServerName, data: outerSNIData})
		updated = append(updated, ch.extensions[insertAt:]...)
		ch.extensions = updated
		effectiveSNIIdx = insertAt
		if ch.echExtIdx >= insertAt {
			ch.echExtIdx++
		}
	}

	// Build ECH extension with zeroed payload placeholder so serialization gives exact AAD bytes.
	echExt := make([]byte, echExtHeaderLen+targetCTLen)
	echExt[0] = echTypeOuter
	binary.BigEndian.PutUint16(echExt[1:3], echKDFHKDFSHA256)
	binary.BigEndian.PutUint16(echExt[3:5], echAEADAES128GCM)
	echExt[5] = cfgID
	binary.BigEndian.PutUint16(echExt[6:8], uint16(len(ephPubBytes)))
	copy(echExt[8:40], ephPubBytes)
	binary.BigEndian.PutUint16(echExt[40:42], uint16(targetCTLen))

	if ch.echExtIdx >= 0 {
		ch.extensions[ch.echExtIdx].data = echExt
	} else {
		echInsertAt := findECHInsertIdx(ch.extensions, effectiveSNIIdx)
		updated := make([]tlsExtension, 0, len(ch.extensions)+1)
		updated = append(updated, ch.extensions[:echInsertAt]...)
		updated = append(updated, tlsExtension{typ: extECH, data: echExt})
		updated = append(updated, ch.extensions[echInsertAt:]...)
		ch.extensions = updated
	}

	outer, echDataOffset, err := ch.serializeWithECHOffset()
	if err != nil {
		return nil, err
	}
	aad, err := buildECHOuterAAD(outer, echDataOffset, targetCTLen)
	if err != nil {
		return nil, err
	}
	ct := aead.Seal(nil, nonce, pt, aad)
	if len(ct) != targetCTLen {
		return nil, errors.New("unexpected sealed ciphertext length")
	}
	copy(outer[echDataOffset+echExtHeaderLen:echDataOffset+echExtHeaderLen+targetCTLen], ct)
	return outer, nil
}

// UnmaskECHClientHello validates, decrypts, anti-replays, and restores the original ClientHello.
func UnmaskECHClientHello(
	raw []byte,
	serverPriv *ecdh.PrivateKey,
	secret string,
	allowedSNIs map[string]bool,
	now time.Time,
	maxSkew time.Duration,
	replaySeen func([32]byte) bool,
) ([]byte, SpliceTarget, error) {
	if serverPriv == nil || secret == "" {
		return nil, SpliceTarget{}, errors.New("ECH-Splice not configured")
	}
	salt := deriveECHSalt(secret)
	serverPubBytes := serverPriv.PublicKey().Bytes()
	var checker func([32]byte) replayResult
	if replaySeen != nil {
		checker = func(eph [32]byte) replayResult {
			if replaySeen(eph) {
				return replayDuplicate
			}
			return replayOK
		}
	}
	return unmaskECHClientHelloWithKeys(raw, serverPriv, serverPubBytes, salt[:], allowedSNIs, now, maxSkew, checker)
}

func unmaskECHClientHelloWithKeys(
	raw []byte,
	serverPriv *ecdh.PrivateKey,
	serverPubBytes []byte,
	salt []byte,
	allowedSNIs map[string]bool,
	now time.Time,
	maxSkew time.Duration,
	replayCheck func([32]byte) replayResult,
) ([]byte, SpliceTarget, error) {
	ch, err := parseClientHello(raw)
	if err != nil {
		return nil, SpliceTarget{}, err
	}
	if !ch.offersTLS13 {
		return nil, SpliceTarget{}, errors.New("outer ClientHello does not offer TLS 1.3")
	}
	if ch.sniExtIdx < 0 || ch.echExtIdx < 0 || ch.echExtDataOffset < 0 {
		return nil, SpliceTarget{}, errors.New("missing SNI or ECH extension")
	}
	normSNI := strings.ToLower(strings.TrimSuffix(ch.sni, "."))
	if len(allowedSNIs) > 0 && !allowedSNIs[normSNI] {
		return nil, SpliceTarget{}, fmt.Errorf("outer SNI %q not allowed by REALITY serverNames", ch.sni)
	}

	echData := ch.extensions[ch.echExtIdx].data
	if len(echData) < echExtHeaderLen+echMinPayloadLen {
		return nil, SpliceTarget{}, errors.New("ECH extension too short")
	}
	if echData[0] != echTypeOuter ||
		binary.BigEndian.Uint16(echData[1:3]) != echKDFHKDFSHA256 ||
		binary.BigEndian.Uint16(echData[3:5]) != echAEADAES128GCM ||
		binary.BigEndian.Uint16(echData[6:8]) != 32 {
		return nil, SpliceTarget{}, errors.New("ECH header mismatch")
	}
	cfgID := echData[5]
	var ephPubBytes [32]byte
	copy(ephPubBytes[:], echData[8:40])
	payloadLen := int(binary.BigEndian.Uint16(echData[40:42]))
	if payloadLen < echMinPayloadLen || (payloadLen-16)%32 != 0 || echExtHeaderLen+payloadLen != len(echData) {
		return nil, SpliceTarget{}, errors.New("ECH payload length mismatch")
	}
	ct := echData[echExtHeaderLen:]

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes[:])
	if err != nil {
		return nil, SpliceTarget{}, err
	}
	shared, err := serverPriv.ECDH(ephPub)
	if err != nil {
		return nil, SpliceTarget{}, err
	}

	aead, nonce, err := deriveECHAEAD(shared, salt, ephPubBytes[:], serverPubBytes, cfgID)
	if err != nil {
		return nil, SpliceTarget{}, err
	}
	aad, err := buildECHOuterAAD(raw, ch.echExtDataOffset, payloadLen)
	if err != nil {
		return nil, SpliceTarget{}, err
	}
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, SpliceTarget{}, errors.New("ECH AEAD authentication failed")
	}

	if len(pt) < 1+8+1+2+2+2+1+2+2 || pt[0] != echPayloadVersion {
		return nil, SpliceTarget{}, errors.New("invalid ECH payload version or length")
	}
	tsMs := int64(binary.BigEndian.Uint64(pt[1:9]))
	ts := time.UnixMilli(tsMs)
	if maxSkew > 0 && now.Sub(ts).Abs() > maxSkew {
		return nil, SpliceTarget{}, errECHTimestampSkew
	}
	if replayCheck != nil {
		switch replayCheck(ephPubBytes) {
		case replayDuplicate:
			return nil, SpliceTarget{}, errECHReplayDetected
		case replayFull:
			return nil, SpliceTarget{}, errECHReplayCacheFull
		}
	}

	pos := 9
	var target SpliceTarget
	target.AddrType = pt[pos]
	pos++
	switch target.AddrType {
	case echAtypIPv4:
		if pos+4 > len(pt) {
			return nil, SpliceTarget{}, errors.New("truncated IPv4 address")
		}
		target.IP = netip.AddrFrom4([4]byte(pt[pos : pos+4]))
		pos += 4
	case echAtypIPv6:
		if pos+16 > len(pt) {
			return nil, SpliceTarget{}, errors.New("truncated IPv6 address")
		}
		target.IP = netip.AddrFrom16([16]byte(pt[pos : pos+16]))
		pos += 16
	case echAtypDomain:
		if pos >= len(pt) {
			return nil, SpliceTarget{}, errors.New("truncated domain length")
		}
		dLen := int(pt[pos])
		pos++
		if dLen == 0 || pos+dLen > len(pt) {
			return nil, SpliceTarget{}, errors.New("invalid domain length")
		}
		target.Domain = string(pt[pos : pos+dLen])
		pos += dLen
	default:
		return nil, SpliceTarget{}, errors.New("invalid atyp")
	}
	if pos+2 > len(pt) {
		return nil, SpliceTarget{}, errors.New("truncated port")
	}
	target.Port = binary.BigEndian.Uint16(pt[pos : pos+2])
	pos += 2
	if err := validateTargetHost(target); err != nil {
		return nil, SpliceTarget{}, err
	}

	if pos+4 > len(pt) {
		return nil, SpliceTarget{}, errors.New("truncated origSNI metadata")
	}
	origSNIIdx := int(int16(binary.BigEndian.Uint16(pt[pos : pos+2])))
	pos += 2
	origSNILen := int(binary.BigEndian.Uint16(pt[pos : pos+2]))
	pos += 2
	if pos+origSNILen > len(pt) {
		return nil, SpliceTarget{}, errors.New("truncated origSNI bytes")
	}
	origSNI := append([]byte(nil), pt[pos:pos+origSNILen]...)
	pos += origSNILen

	if origSNIIdx >= 0 && origSNILen == 0 {
		return nil, SpliceTarget{}, errors.New("empty origSNI with non-negative origSNIIdx")
	}
	if origSNIIdx < 0 && origSNILen != 0 {
		return nil, SpliceTarget{}, errors.New("non-empty SNI with origSNIIdx == -1")
	}

	if pos+3 > len(pt) {
		return nil, SpliceTarget{}, errors.New("truncated origECH metadata")
	}
	hadOrigECH := pt[pos]
	pos++
	origECHLen := int(binary.BigEndian.Uint16(pt[pos : pos+2]))
	pos += 2
	if hadOrigECH == 0 && origECHLen != 0 {
		return nil, SpliceTarget{}, errors.New("non-empty origECH with hadOrigECH == 0")
	}
	if pos+origECHLen+2 > len(pt) {
		return nil, SpliceTarget{}, errors.New("truncated origECH data")
	}
	origECH := append([]byte(nil), pt[pos:pos+origECHLen]...)
	pos += origECHLen

	padLen := int(binary.BigEndian.Uint16(pt[len(pt)-2:]))
	if len(pt)-2-pos != padLen {
		return nil, SpliceTarget{}, errors.New("trailing padding length mismatch")
	}

	// Restore ECH extension first so origSNIIdx matches the original extension slice.
	if hadOrigECH != 0 {
		ch.extensions[ch.echExtIdx].data = origECH
	} else {
		ch.extensions = append(ch.extensions[:ch.echExtIdx], ch.extensions[ch.echExtIdx+1:]...)
	}

	// Restore or remove SNI extension.
	curSNIIdx := -1
	for i, ext := range ch.extensions {
		if ext.typ == extServerName {
			curSNIIdx = i
			break
		}
	}
	if curSNIIdx < 0 {
		return nil, SpliceTarget{}, errors.New("SNI extension missing after ECH restore")
	}
	if origSNIIdx == -1 {
		ch.extensions = append(ch.extensions[:curSNIIdx], ch.extensions[curSNIIdx+1:]...)
	} else {
		if curSNIIdx != origSNIIdx {
			return nil, SpliceTarget{}, errors.New("SNI extension index mismatch")
		}
		ch.extensions[curSNIIdx].data = origSNI
	}

	restored, err := ch.serialize()
	if err != nil {
		return nil, SpliceTarget{}, err
	}
	checkCH, err := parseClientHello(restored)
	if err != nil || !checkCH.offersTLS13 {
		return nil, SpliceTarget{}, errors.New("restored ClientHello failed TLS 1.3 verification")
	}
	return restored, target, nil
}

// ServerHelloKind classifies the server's initial TLS response during ECH-Splice probing.
type ServerHelloKind uint8

const (
	SHIncomplete ServerHelloKind = iota
	SHTLS13
	SHHRR
	SHNonTLS13
	SHAlert
)

const (
	shIncomplete = SHIncomplete
	shTLS13      = SHTLS13
	shHRR        = SHHRR
	shNonTLS13   = SHNonTLS13
	shAlert      = SHAlert
)

func classifyServerHelloBody(sh []byte) ServerHelloKind {
	if len(sh) < 38 || sh[0] != 0x03 || sh[1] != 0x03 {
		return SHNonTLS13
	}
	// RFC 8446 Section 4.1.3: HelloRetryRequest uses the same HandshakeType and
	// supported_versions=0x0304 as ServerHello, distinguished by its fixed 32B Random.
	// Allowing HRR to splice would cause the client's ClientHello2 to carry plaintext SNI.
	if bytes.Equal(sh[2:34], hrrMagicRandom[:]) {
		return SHHRR
	}
	pos := 34
	if pos >= len(sh) {
		return SHNonTLS13
	}
	sidLen := int(sh[pos])
	pos++
	if pos+sidLen+3 > len(sh) {
		return SHNonTLS13
	}
	pos += sidLen + 2 + 1 // cipher_suite(2) + compression_method(1)
	if pos == len(sh) {
		return SHNonTLS13
	}
	if pos+2 > len(sh) {
		return SHNonTLS13
	}
	extLen := int(binary.BigEndian.Uint16(sh[pos : pos+2]))
	pos += 2
	if pos+extLen != len(sh) {
		return SHNonTLS13
	}
	end := pos + extLen
	for pos+4 <= end {
		typ := binary.BigEndian.Uint16(sh[pos : pos+2])
		l := int(binary.BigEndian.Uint16(sh[pos+2 : pos+4]))
		pos += 4
		if pos+l > end {
			return SHNonTLS13
		}
		if typ == extSupportedVersions && l == 2 && sh[pos] == 0x03 && sh[pos+1] == 0x04 {
			return SHTLS13
		}
		pos += l
	}
	return SHNonTLS13
}

// ClassifyServerHello distinguishes TLS 1.3 ServerHello, RFC 8446 HelloRetryRequest,
// TLS Alerts, non-TLS1.3 responses, and incomplete fragmented records.
func ClassifyServerHello(data []byte) ServerHelloKind {
	if len(data) == 0 {
		return SHIncomplete
	}
	if data[0] == 0x15 {
		return SHAlert
	}
	if data[0] != 0x16 {
		return SHNonTLS13
	}

	var hsBuf []byte
	pos := 0
	for pos < len(data) {
		if data[pos] == 0x15 {
			return SHAlert
		}
		if data[pos] != 0x16 {
			return SHNonTLS13
		}
		if pos+5 > len(data) {
			return SHIncomplete
		}
		if data[pos+1] != 0x03 || data[pos+2] < 0x01 || data[pos+2] > 0x04 {
			return SHNonTLS13
		}
		recLen := int(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
		if recLen == 0 || recLen > 16384 {
			return SHNonTLS13
		}
		if pos+5+recLen > len(data) {
			return SHIncomplete
		}
		rec := data[pos+5 : pos+5+recLen]
		pos += 5 + recLen

		if hsBuf == nil {
			if len(rec) >= 4 {
				if rec[0] != 0x02 {
					return SHNonTLS13
				}
				hsLen := int(rec[1])<<16 | int(rec[2])<<8 | int(rec[3])
				if hsLen < 38 || 4+hsLen > 16384 {
					return SHNonTLS13
				}
				if len(rec) >= 4+hsLen {
					return classifyServerHelloBody(rec[4 : 4+hsLen])
				}
			}
			hsBuf = make([]byte, 0, len(rec)+256)
		}
		if len(hsBuf)+len(rec) > 16384 {
			return SHNonTLS13
		}
		hsBuf = append(hsBuf, rec...)
		if hsBuf[0] != 0x02 {
			return SHNonTLS13
		}
		if len(hsBuf) >= 4 {
			hsLen := int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if hsLen < 38 || 4+hsLen > 16384 {
				return SHNonTLS13
			}
			if len(hsBuf) >= 4+hsLen {
				return classifyServerHelloBody(hsBuf[4 : 4+hsLen])
			}
		}
	}
	return SHIncomplete
}

func classifyServerHello(data []byte) ServerHelloKind {
	return ClassifyServerHello(data)
}

// FirstWriteVerdict classifies the client's initial bytes for client-side ECH-Splice eligibility.
type FirstWriteVerdict uint8

const (
	FirstWriteNeedMore FirstWriteVerdict = iota
	FirstWriteTLS13
	FirstWriteTLSNon13
	FirstWriteNonTLS
	FirstWriteBypassTLS13
)

// InspectClientFirstWrite determines whether initial client payload contains a complete
// TLS 1.3 ClientHello suitable for ECH-Splice.
func InspectClientFirstWrite(data []byte) (FirstWriteVerdict, int, error) {
	if len(data) == 0 {
		return FirstWriteNeedMore, 0, nil
	}
	if data[0] != 0x16 {
		return FirstWriteNonTLS, 0, nil
	}
	if len(data) < 5 {
		return FirstWriteNeedMore, 0, nil
	}
	if data[1] != 0x03 || data[2] < 0x01 || data[2] > 0x04 {
		return FirstWriteNonTLS, 0, nil
	}
	n := int(binary.BigEndian.Uint16(data[3:5]))
	if n < 4 || n > 16384 {
		return FirstWriteNonTLS, 0, nil
	}
	total := 5 + n
	if len(data) >= 6 && data[5] != 0x01 {
		return FirstWriteNonTLS, 0, nil
	}
	if len(data) < total {
		return FirstWriteNeedMore, total, nil
	}
	ch, err := parseClientHello(data[:total])
	if err != nil {
		return FirstWriteNonTLS, total, err
	}
	if !ch.offersTLS13 {
		return FirstWriteTLSNon13, total, nil
	}
	if ch.hasPreSharedKey || ch.hasEarlyData {
		return FirstWriteBypassTLS13, total, nil
	}
	return FirstWriteTLS13, total, nil
}

// ReadSpliceServerHello reads from conn until a full ServerHello/Alert is classified or timeout/EOF occurs.
func ReadSpliceServerHello(conn stdnet.Conn, timeout time.Duration) ([]byte, ServerHelloKind, error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}
	var shBuf [maxProbeServerHello]byte
	total := 0
	var kind ServerHelloKind
	var rerr error
	for total < len(shBuf) {
		var n int
		n, rerr = conn.Read(shBuf[total:])
		if n > 0 {
			total += n
			kind = ClassifyServerHello(shBuf[:total])
			if kind != SHIncomplete {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	if total == 0 {
		return nil, kind, rerr
	}
	return append([]byte(nil), shBuf[:total]...), kind, rerr
}

// IsTLS13ServerHello validates that a TLS record contains a genuine TLS 1.3 ServerHello
// (and explicitly excludes TLS 1.3 HelloRetryRequest).
func IsTLS13ServerHello(data []byte) bool {
	return ClassifyServerHello(data) == SHTLS13
}

// IsTLS13HelloRetryRequest reports whether data holds an RFC 8446 HelloRetryRequest.
func IsTLS13HelloRetryRequest(data []byte) bool {
	return ClassifyServerHello(data) == SHHRR
}

// SpliceHandler intercepts incoming REALITY connections to handle opt-in ECH-Splice sessions.
type SpliceHandler struct {
	salt        [32]byte
	serverPriv  *ecdh.PrivateKey
	serverPub   [32]byte
	serverNames map[string]bool
	maxSkew     time.Duration
	dialFn      SpliceDialFunc
	dispatchFn  SpliceDispatchFunc
	replay      *shardedReplayCache
}

func buildSpliceHandler(cfg *Config, realityCfg *goreality.Config, dialFn SpliceDialFunc, dispatchFn SpliceDispatchFunc) *SpliceHandler {
	if cfg == nil || !cfg.EnableEchSplice || cfg.SpliceSecret == "" || realityCfg == nil || realityCfg.PrivateKey == nil {
		return nil
	}
	if dialFn == nil && dispatchFn == nil {
		return nil
	}
	priv := realityCfg.PrivateKey
	skew := defaultSpliceSkew
	if cfg.SpliceMaxTimeDiff > 0 {
		skew = time.Duration(cfg.SpliceMaxTimeDiff) * time.Millisecond
	} else if realityCfg.MaxTimeDiff > 0 {
		skew = realityCfg.MaxTimeDiff
	}
	if skew < minSpliceSkew {
		skew = minSpliceSkew
	}
	names := make(map[string]bool, len(realityCfg.ServerNames))
	for k, v := range realityCfg.ServerNames {
		if v {
			names[strings.ToLower(strings.TrimSuffix(k, "."))] = true
		}
	}
	var serverPub [32]byte
	copy(serverPub[:], priv.PublicKey().Bytes())
	return &SpliceHandler{
		salt:        deriveECHSalt(cfg.SpliceSecret),
		serverPriv:  priv,
		serverPub:   serverPub,
		serverNames: names,
		maxSkew:     skew,
		dialFn:      dialFn,
		dispatchFn:  dispatchFn,
		replay:      newShardedReplayCache(time.Now()),
	}
}

// NewSpliceHandler returns nil unless cfg enables SpliceSecret.
func NewSpliceHandler(cfg *Config, realityCfg *goreality.Config, dialFn SpliceDialFunc) *SpliceHandler {
	return buildSpliceHandler(cfg, realityCfg, dialFn, nil)
}

// NewSpliceHandlerWithDispatcher creates a SpliceHandler wired to Xray's Dispatcher + freedom + splice(2).
func NewSpliceHandlerWithDispatcher(cfg *Config, realityCfg *goreality.Config, dispatchFn SpliceDispatchFunc) *SpliceHandler {
	return buildSpliceHandler(cfg, realityCfg, nil, dispatchFn)
}

func (h *SpliceHandler) seenReplay(eph [32]byte, now time.Time) replayResult {
	return h.replay.seenOrInsert(eph, now, h.maxSkew)
}

func readInitialClientHello(conn net.Conn) ([]byte, error) {
	_ = conn.SetReadDeadline(time.Now().Add(probeClientHelloTimeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	bufData := make([]byte, 0, 2048)
	var hdr [5]byte
	for len(bufData) < 5 {
		n, err := conn.Read(hdr[:5-len(bufData)])
		if n > 0 {
			bufData = append(bufData, hdr[:n]...)
			if bufData[0] != 0x16 {
				return bufData, nil
			}
			if len(bufData) >= 3 && (bufData[1] != 0x03 || bufData[2] < 0x01 || bufData[2] > 0x04) {
				return bufData, nil
			}
		}
		if err != nil {
			var ne stdnet.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return bufData, nil
			}
			return bufData, err
		}
	}

	recLen := int(binary.BigEndian.Uint16(bufData[3:5]))
	if recLen < 4 || recLen > maxProbeClientHello {
		return bufData, nil
	}
	targetTotal := 5 + recLen
	tmp := make([]byte, 2048)
	for len(bufData) < targetTotal {
		rem := targetTotal - len(bufData)
		if rem > len(tmp) {
			rem = len(tmp)
		}
		n, err := conn.Read(tmp[:rem])
		if n > 0 {
			bufData = append(bufData, tmp[:n]...)
			if len(bufData) >= 6 && bufData[5] != 0x01 {
				return bufData, nil
			}
		}
		if err != nil {
			var ne stdnet.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return bufData, nil
			}
			return bufData, err
		}
	}
	return bufData, nil
}

// HandleOrPassThrough inspects the initial ClientHello. If authenticated as ECH-Splice,
// it handles the connection directly and returns handled=true. Otherwise it returns a
// PrefixConn replaying the peeked bytes for standard REALITY handling.
// Any non-nil error guarantees conn has been closed.
func (h *SpliceHandler) HandleOrPassThrough(conn net.Conn) (net.Conn, bool, error) {
	raw, err := readInitialClientHello(conn)
	if err != nil && len(raw) == 0 {
		_ = conn.Close()
		return nil, false, err
	}
	if err != nil && !errors.Is(err, io.EOF) {
		_ = conn.Close()
		return nil, false, err
	}

	passThrough := func() (net.Conn, bool, error) {
		return newPrefixConn(conn, raw), false, nil
	}

	if len(raw) < 5 || raw[0] != 0x16 {
		return passThrough()
	}
	recLen := int(binary.BigEndian.Uint16(raw[3:5]))
	if len(raw) != 5+recLen {
		return passThrough()
	}

	now := time.Now()
	origCH, target, unmaskErr := unmaskECHClientHelloWithKeys(
		raw,
		h.serverPriv,
		h.serverPub[:],
		h.salt[:],
		h.serverNames,
		now,
		h.maxSkew,
		func(eph [32]byte) replayResult {
			return h.seenReplay(eph, now)
		},
	)
	if unmaskErr != nil {
		if errors.Is(unmaskErr, errECHTimestampSkew) || errors.Is(unmaskErr, errECHReplayCacheFull) {
			xrayerrors.LogWarning(context.Background(), "REALITY ECH-Splice: authenticated client rejected (", unmaskErr, "), closing for client REALITY fallback")
			_ = conn.Close()
			return nil, true, nil
		}
		return passThrough()
	}

	dest, err := target.Destination()
	if err != nil {
		return passThrough()
	}

	h.serveSpliced(conn, origCH, dest)
	return nil, true, nil
}

func (h *SpliceHandler) serveSpliced(clientConn net.Conn, origCH []byte, dest net.Destination) {
	if h.dispatchFn != nil {
		h.serveSplicedViaDispatcher(clientConn, origCH, dest)
		return
	}
	h.serveSplicedDirect(clientConn, origCH, dest)
}

func (h *SpliceHandler) serveSplicedViaDispatcher(clientConn net.Conn, origCH []byte, dest net.Destination) {
	var madeLink atomic.Bool
	dispatchErr := h.dispatchFn(dest, clientConn, func(statConn net.Conn, cancel context.CancelFunc) (*session.Inbound, *transport.Link, func()) {
		madeLink.Store(true)
		inbound := &session.Inbound{
			Name:          "reality-ech-splice",
			Conn:          statConn,
			CanSpliceCopy: 2,
		}
		gate := newSpliceGateWriter(statConn, inbound, dest, cancel)
		link := &transport.Link{
			Reader: &splicePrefixReader{
				prefix: origCH,
				conn:   statConn,
				reader: buf.NewReader(statConn),
			},
			Writer: gate,
		}
		cleanup := func() {
			gate.stopTimer()
			_ = statConn.Close()
		}
		return inbound, link, cleanup
	})
	if dispatchErr != nil {
		if !madeLink.Load() {
			_ = clientConn.Close()
		}
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: dispatch ", dest, " failed: ", dispatchErr)
	}
}

func (h *SpliceHandler) serveSplicedDirect(clientConn net.Conn, origCH []byte, dest net.Destination) {
	ctx, cancel := context.WithTimeout(context.Background(), probeServerHelloTimeout)
	targetConn, err := h.dialFn(ctx, dest)
	cancel()
	if err != nil {
		_ = clientConn.Close()
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: dial ", dest, " failed: ", err)
		return
	}
	defer targetConn.Close()
	defer clientConn.Close()

	if _, err := writeAll(targetConn, origCH); err != nil {
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: write ClientHello to ", dest, " failed: ", err)
		return
	}

	if setter, ok := targetConn.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = setter.SetReadDeadline(time.Now().Add(probeServerHelloTimeout))
	}
	var shBuf [maxProbeServerHello]byte
	shTotal := 0
	var kind ServerHelloKind
	for shTotal < len(shBuf) {
		n, rerr := targetConn.Read(shBuf[shTotal:])
		if n > 0 {
			shTotal += n
			kind = classifyServerHello(shBuf[:shTotal])
			if kind != shIncomplete {
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	if setter, ok := targetConn.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = setter.SetReadDeadline(time.Time{})
	}

	switch kind {
	case shTLS13:
		// ok
	case shHRR:
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", dest, " sent HelloRetryRequest, aborting splice without poisoning TLS 1.3 cache")
		return
	case shAlert:
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", dest, " sent TLS Alert, aborting splice without poisoning TLS 1.3 cache")
		return
	case shNonTLS13:
		MarkNonTLS13Target(dest)
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", dest, " is not TLS 1.3, aborting splice for REALITY fallback (enableXTLS=false)")
		return
	default:
		// Incomplete/EOF/timeout before a ServerHello: abort cleanly without marking nonTLS13.
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", dest, " failed ServerHello read before confirmation")
		return
	}

	if _, err := writeAll(clientConn, shBuf[:shTotal]); err != nil {
		return
	}

	xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: spliced ", clientConn.RemoteAddr(), " -> ", dest, " (TLS 1.3 confirmed)")

	t1 := func() error {
		defer closeWriteOrClose(targetConn)
		_, err := io.Copy(targetConn, clientConn)
		return err
	}
	t2 := func() error {
		defer closeWriteOrClose(clientConn)
		_, err := io.Copy(clientConn, targetConn)
		return err
	}
	_ = task.Run(context.Background(), t1, t2)
}

func closeWriteViaUnwrap(c any) (error, bool) {
	cur := c
	for i := 0; i < 16 && cur != nil; i++ {
		if cw, ok := cur.(interface{ CloseWrite() error }); ok {
			return cw.CloseWrite(), true
		}
		var next any
		if sc, ok := cur.(stat.Connection); ok {
			if u := stat.TryUnwrapStatsConn(sc); u != nil && any(u) != cur {
				next = u
			}
		}
		if next == nil {
			switch w := cur.(type) {
			case interface{ Raw() stdnet.Conn }:
				next = w.Raw()
			case interface{ RawConn() net.Conn }:
				next = w.RawConn()
			case interface{ Upstream() stdnet.Conn }:
				next = w.Upstream()
			}
		}
		if next == nil || next == cur {
			break
		}
		cur = next
	}
	return nil, false
}

func closeWriteOrClose(c io.ReadWriteCloser) {
	if _, ok := closeWriteViaUnwrap(c); ok {
		return
	}
	_ = c.Close()
}

type splicePrefixReader struct {
	prefix []byte
	conn   net.Conn
	reader buf.Reader
}

func (r *splicePrefixReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if len(r.prefix) > 0 {
		p := r.prefix
		r.prefix = nil
		var mb buf.MultiBuffer
		for len(p) > 0 {
			b := buf.New()
			n := copy(b.Extend(buf.Size), p)
			b.Resize(0, int32(n))
			mb = append(mb, b)
			p = p[n:]
		}
		return mb, nil
	}
	return r.reader.ReadMultiBuffer()
}

func (r *splicePrefixReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	if len(r.prefix) > 0 {
		return r.ReadMultiBuffer()
	}
	if tr, ok := r.reader.(buf.TimeoutReader); ok {
		return tr.ReadMultiBufferTimeout(timeout)
	}
	if r.conn != nil && timeout > 0 {
		_ = r.conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = r.conn.SetReadDeadline(time.Time{}) }()
	}
	mb, err := r.reader.ReadMultiBuffer()
	if err != nil {
		var ne stdnet.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, buf.ErrReadTimeout
		}
	}
	return mb, err
}

func (r *splicePrefixReader) Interrupt() {
	common.Interrupt(r.reader)
	if r.conn != nil {
		_ = r.conn.SetReadDeadline(time.Unix(1, 0))
	}
}

type spliceGateWriter struct {
	clientConn net.Conn
	rawWriter  buf.Writer
	inbound    *session.Inbound
	dest       net.Destination
	cancel     context.CancelFunc
	timer      *time.Timer
	decided    atomic.Bool
	confirmed  atomic.Bool
	probeBuf   []byte
}

func newSpliceGateWriter(clientConn net.Conn, inbound *session.Inbound, dest net.Destination, cancel context.CancelFunc) *spliceGateWriter {
	w := &spliceGateWriter{
		clientConn: clientConn,
		rawWriter:  buf.NewWriter(clientConn),
		inbound:    inbound,
		dest:       dest,
		cancel:     cancel,
	}
	w.timer = time.AfterFunc(probeServerHelloTimeout, func() {
		if w.decided.CompareAndSwap(false, true) {
			w.cancel()
			_ = w.clientConn.Close()
		}
	})
	return w
}

func (w *spliceGateWriter) stopTimer() {
	if w.timer != nil {
		w.timer.Stop()
	}
}

func (w *spliceGateWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.confirmed.Load() {
		return w.rawWriter.WriteMultiBuffer(mb)
	}
	if w.decided.Load() {
		buf.ReleaseMulti(mb)
		return io.ErrClosedPipe
	}

	for _, b := range mb {
		if b.Len() > 0 {
			w.probeBuf = append(w.probeBuf, b.Bytes()...)
		}
	}
	buf.ReleaseMulti(mb)

	if len(w.probeBuf) == 0 {
		return nil
	}

	kind := classifyServerHello(w.probeBuf)
	if kind == shIncomplete && len(w.probeBuf) < maxProbeServerHello {
		return nil
	}

	if !w.decided.CompareAndSwap(false, true) {
		w.probeBuf = nil
		return io.ErrClosedPipe
	}
	w.stopTimer()

	switch kind {
	case shTLS13:
		_ = w.clientConn.SetDeadline(time.Time{})
		payload := w.probeBuf
		w.probeBuf = nil
		if _, err := writeAll(w.clientConn, payload); err != nil {
			w.cancel()
			return err
		}
		w.confirmed.Store(true)
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: spliced ", w.clientConn.RemoteAddr(), " -> ", w.dest, " (TLS 1.3 confirmed)")
		// Flipped synchronously on responseDone goroutine before CopyRawConnIfExist's next iteration.
		w.inbound.CanSpliceCopy = 1
		return nil
	case shHRR:
		w.probeBuf = nil
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", w.dest, " sent HelloRetryRequest, aborting splice without poisoning TLS 1.3 cache")
		w.cancel()
		_ = w.clientConn.Close()
		return io.ErrClosedPipe
	case shAlert:
		w.probeBuf = nil
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", w.dest, " sent TLS Alert, aborting splice without poisoning TLS 1.3 cache")
		w.cancel()
		_ = w.clientConn.Close()
		return io.ErrClosedPipe
	case shNonTLS13:
		w.probeBuf = nil
		MarkNonTLS13Target(w.dest)
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", w.dest, " is not TLS 1.3, aborting splice for REALITY fallback (enableXTLS=false)")
		w.cancel()
		_ = w.clientConn.Close()
		return io.ErrClosedPipe
	default:
		w.probeBuf = nil
		w.cancel()
		_ = w.clientConn.Close()
		return io.ErrClosedPipe
	}
}

func (w *spliceGateWriter) Close() error {
	if w.decided.CompareAndSwap(false, true) {
		w.stopTimer()
	}
	_ = common.Close(w.rawWriter)
	if !w.confirmed.Load() {
		w.cancel()
		_ = w.clientConn.Close()
		return nil
	}
	closeWriteOrClose(w.clientConn)
	return nil
}

func (w *spliceGateWriter) Interrupt() {
	if w.decided.CompareAndSwap(false, true) {
		w.stopTimer()
	}
	w.cancel()
	common.Interrupt(w.rawWriter)
	_ = w.clientConn.Close()
}

func writeAll(w io.Writer, b []byte) (int, error) {
	total := 0
	for total < len(b) {
		n, err := w.Write(b[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

// PrefixConn replays an initial byte slice before reading from the underlying net.Conn.
type PrefixConn struct {
	net.Conn
	prefixDone atomic.Bool
	mu         sync.Mutex
	prefix     []byte
	off        int
}

func newPrefixConn(c net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return c
	}
	return &PrefixConn{
		Conn:   c,
		prefix: prefix,
	}
}

func (c *PrefixConn) Read(p []byte) (int, error) {
	if c.prefixDone.Load() {
		return c.Conn.Read(p)
	}
	c.mu.Lock()
	if c.off < len(c.prefix) {
		n := copy(p, c.prefix[c.off:])
		c.off += n
		if c.off >= len(c.prefix) {
			c.prefix = nil
			c.off = 0
			c.prefixDone.Store(true)
		}
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(p)
}

func (c *PrefixConn) CloseWrite() error {
	if err, ok := closeWriteViaUnwrap(c.Conn); ok {
		return err
	}
	return c.Conn.Close()
}

func (c *PrefixConn) RawConn() net.Conn {
	return c.Conn
}

func (c *PrefixConn) Upstream() stdnet.Conn {
	return c.Conn
}
