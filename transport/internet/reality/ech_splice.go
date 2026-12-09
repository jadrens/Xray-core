package reality

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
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
	"github.com/xtls/xray-core/common/bytespool"
	xrayerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/task"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet/stat"
)

const (
	echPayloadVersion = 4
	echAuthTagLen     = 8

	echTypeOuter     = 0x00
	echKDFHKDFSHA256 = 0x0001
	echAEADAES128GCM = 0x0001
	echExtHeaderLen  = 42 // type(1) + kdf(2) + aead(2) + cfgID(1) + encLen(2) + enc(32) + payloadLen(2)
	echMinPayloadLen = 144

	echWireV4Marker      byte = 0x40
	echVersionHeaderMask byte = 0xc0

	echFlagInPlaceReality   byte = 0x01
	echFlagSNIMatchesTarget byte = 0x02
	echFlagHasOrigECH       byte = 0x04
	echFlagDefaultPort443   byte = 0x08
	echFlagTokenizedDomain  byte = 0x10
	echFlagCompactOrigECH   byte = 0x20
	echFlagMask             byte = 0x3f
	echNoSNIIdx             byte = 0xff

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

// DeriveECHSalt derives the 32-byte Wire v4 salt from spliceSecret.
func DeriveECHSalt(secret string) [32]byte {
	return sha256.Sum256([]byte("xray-reality-ech-splice-v4:" + secret))
}

func deriveECHSalt(secret string) [32]byte {
	return DeriveECHSalt(secret)
}

// DeriveECHUserShortID derives a 2-byte routing tag from a normalized VLESS UUID.
// Matches vless.DeriveUserShortID byte-for-byte.
func DeriveECHUserShortID(userUUID [16]byte) uint16 {
	norm := userUUID
	norm[6] = 0
	norm[7] = 0
	var msg [32]byte
	copy(msg[:16], "xray-ech-uid-v4:")
	copy(msg[16:32], norm[:])
	h := sha256.Sum256(msg[:])
	return binary.BigEndian.Uint16(h[:2])
}

func deriveECHEtM(shared, salt []byte, ephPub, serverPub []byte, cfgID byte) (cipher.Stream, [32]byte, error) {
	var infoBuf [96]byte
	info := append(infoBuf[:0], "xray-reality-ech-splice-v4-etm"...)
	info = append(info, ephPub...)
	info = append(info, serverPub...)
	info = append(info, cfgID)

	var macKey [32]byte
	keyMaterial, err := hkdf.Key(sha256.New, shared, salt, string(info), 64)
	if err != nil {
		return nil, macKey, err
	}
	block, err := aes.NewCipher(keyMaterial[:16])
	if err != nil {
		return nil, macKey, err
	}
	stream := cipher.NewCTR(block, keyMaterial[16:32])
	copy(macKey[:], keyMaterial[32:64])
	return stream, macKey, nil
}

func sealECHPayloadEtM(stream cipher.Stream, macKey [32]byte, aad, pt, dst []byte) []byte {
	need := len(pt) + echAuthTagLen
	var out []byte
	if cap(dst) >= need {
		out = dst[:need]
	} else {
		out = make([]byte, need)
	}
	ct := out[:len(pt)]
	stream.XORKeyStream(ct, pt)

	mac := hmac.New(sha256.New, macKey[:])
	mac.Write(aad)
	mac.Write(ct)
	var sum [32]byte
	mac.Sum(sum[:0])
	copy(out[len(pt):], sum[:echAuthTagLen])
	return out
}

func openECHPayloadEtM(stream cipher.Stream, macKey [32]byte, aad, wire, dst []byte) ([]byte, error) {
	if len(wire) < echAuthTagLen {
		return nil, errors.New("ECH EtM payload too short")
	}
	ctLen := len(wire) - echAuthTagLen
	ct := wire[:ctLen]
	tag := wire[ctLen:]

	mac := hmac.New(sha256.New, macKey[:])
	mac.Write(aad)
	mac.Write(ct)
	var sum [32]byte
	mac.Sum(sum[:0])
	if !hmac.Equal(tag, sum[:echAuthTagLen]) {
		return nil, errors.New("ECH EtM authentication failed")
	}

	var pt []byte
	if cap(dst) >= ctLen {
		pt = dst[:ctLen]
	} else {
		pt = make([]byte, ctLen)
	}
	stream.XORKeyStream(pt, ct)
	return pt, nil
}

func buildECHOuterAADInto(dst, rawRecord []byte, echExtDataOffset, payloadLen int) ([]byte, error) {
	start := echExtDataOffset + echExtHeaderLen
	end := start + payloadLen
	if echExtDataOffset < 0 || payloadLen < 0 || end > len(rawRecord) {
		return nil, errors.New("ECH payload bounds out of range")
	}
	var aad []byte
	if len(rawRecord) <= cap(dst) {
		aad = dst[:len(rawRecord)]
	} else {
		aad = make([]byte, len(rawRecord))
	}
	copy(aad, rawRecord)
	clear(aad[start:end])
	return aad, nil
}

func buildECHOuterAAD(rawRecord []byte, echExtDataOffset, payloadLen int) ([]byte, error) {
	return buildECHOuterAADInto(nil, rawRecord, echExtDataOffset, payloadLen)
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
	userShortID uint16,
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

type (
	spliceDialerContextKey        struct{}
	spliceDispatcherContextKey    struct{}
	skipClientHandshakeContextKey struct{}
)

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
	count   atomic.Int32
	mu      sync.RWMutex
	entries map[nonTLS13Key]int64
}

var globalNonTLS13Cache = &nonTLS13CacheStore{
	entries: make(map[nonTLS13Key]int64),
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
	nowNano := time.Now().UnixNano()
	globalNonTLS13Cache.mu.Lock()
	defer globalNonTLS13Cache.mu.Unlock()
	if len(globalNonTLS13Cache.entries) >= maxNonTLS13Entries {
		for k, exp := range globalNonTLS13Cache.entries {
			if nowNano >= exp {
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
	globalNonTLS13Cache.entries[key] = nowNano + nonTLS13CacheTTL.Nanoseconds()
	globalNonTLS13Cache.count.Store(int32(len(globalNonTLS13Cache.entries)))
}

// IsNonTLS13Target checks whether a target was recently marked as non-TLS1.3.
func IsNonTLS13Target(dest net.Destination) bool {
	if globalNonTLS13Cache.count.Load() == 0 || !dest.IsValid() || dest.Address == nil {
		return false
	}
	key := makeNonTLS13Key(dest)
	nowNano := time.Now().UnixNano()

	globalNonTLS13Cache.mu.RLock()
	exp, ok := globalNonTLS13Cache.entries[key]
	globalNonTLS13Cache.mu.RUnlock()
	if !ok {
		return false
	}
	if nowNano >= exp {
		globalNonTLS13Cache.mu.Lock()
		if curExp, stillOk := globalNonTLS13Cache.entries[key]; stillOk && nowNano >= curExp {
			delete(globalNonTLS13Cache.entries, key)
			globalNonTLS13Cache.count.Store(int32(len(globalNonTLS13Cache.entries)))
		}
		globalNonTLS13Cache.mu.Unlock()
		return false
	}
	return true
}

type replayShard struct {
	mu       sync.Mutex
	genStart int64
	curr     map[[32]byte]int64
	prev     map[[32]byte]int64
}

type shardedReplayCache struct {
	shards [numReplayShards]replayShard
}

func newShardedReplayCache(now time.Time) *shardedReplayCache {
	c := &shardedReplayCache{}
	nowNano := now.UnixNano()
	for i := range c.shards {
		c.shards[i].genStart = nowNano
		c.shards[i].curr = make(map[[32]byte]int64)
		c.shards[i].prev = make(map[[32]byte]int64)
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
	nowNano := now.UnixNano()
	rotNano := rotateWindow.Nanoseconds()
	if nowNano-s.genStart >= rotNano {
		s.prev = s.curr
		s.curr = make(map[[32]byte]int64)
		s.genStart = nowNano
	}

	if exp, ok := s.curr[eph]; ok && nowNano < exp {
		return replayDuplicate
	}
	if exp, ok := s.prev[eph]; ok && nowNano < exp {
		return replayDuplicate
	}
	if len(s.curr) >= maxReplayPerShard {
		// Evict expired entries from curr before failing closed.
		for k, exp := range s.curr {
			if nowNano >= exp {
				delete(s.curr, k)
			}
		}
		if len(s.curr) >= maxReplayPerShard {
			return replayFull
		}
	}
	s.curr[eph] = nowNano + 2*rotNano
	return replayOK
}

type tlsExtension struct {
	typ  uint16
	data []byte
}

type ParsedClientHello = parsedClientHello

type parsedClientHello struct {
	recordVer        [2]byte
	legacyVer        [2]byte
	random           [32]byte
	sessionID        []byte
	cipherSuites     []byte
	compression      []byte
	extensions       []tlsExtension
	extBuf           [24]tlsExtension
	keyShareData     []byte
	alpnData         []byte
	sni              string
	sniExtIdx        int
	echExtIdx        int
	echExtDataOffset int // offset of extECH.data within the parsed ClientHello record
	offersTLS13      bool
	hasPreSharedKey  bool
	hasEarlyData     bool
}

func parseClientKeyShareGroups(data []byte, dst []uint16) []uint16 {
	if len(data) < 2 {
		return dst[:0]
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen != len(data) {
		return dst[:0]
	}
	pos := 2
	for pos+4 <= len(data) {
		grp := binary.BigEndian.Uint16(data[pos : pos+2])
		kLen := int(binary.BigEndian.Uint16(data[pos+2 : pos+4]))
		pos += 4
		if pos+kLen > len(data) {
			break
		}
		dst = append(dst, grp)
		pos += kLen
	}
	return dst
}

func pickClientALPNBytes(data []byte) []byte {
	if len(data) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if 2+listLen != len(data) {
		return nil
	}
	pos := 2
	for pos < len(data) {
		n := int(data[pos])
		pos++
		if n == 0 || pos+n > len(data) {
			break
		}
		proto := data[pos : pos+n]
		if string(proto) == "h2" || string(proto) == "http/1.1" {
			return proto
		}
		pos += n
	}
	return nil
}

// hasECHExtension scans a complete single-record TLS ClientHello without allocating.
func hasECHExtension(record []byte) bool {
	if len(record) < 5+4+34+1 || record[0] != 0x16 {
		return false
	}
	recLen := int(binary.BigEndian.Uint16(record[3:5]))
	if len(record) != 5+recLen || record[5] != 0x01 {
		return false
	}
	hsLen := int(record[6])<<16 | int(record[7])<<8 | int(record[8])
	if 4+hsLen != recLen {
		return false
	}
	body := record[9:]
	pos := 34
	if pos >= len(body) {
		return false
	}
	sidLen := int(body[pos])
	pos += 1 + sidLen
	if pos+2 > len(body) {
		return false
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2 + csLen
	if pos >= len(body) {
		return false
	}
	compLen := int(body[pos])
	pos += 1 + compLen
	if pos+2 > len(body) {
		return false
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	end := pos + extTotalLen
	if end != len(body) {
		return false
	}
	for pos+4 <= end {
		typ := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return false
		}
		if typ == extECH {
			return true
		}
		pos += extLen
	}
	return false
}

func insertTLSExtension(exts []tlsExtension, idx int, ext tlsExtension) []tlsExtension {
	exts = append(exts, tlsExtension{})
	copy(exts[idx+1:], exts[idx:])
	exts[idx] = ext
	return exts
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
	ch.extensions = ch.extBuf[:0]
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
		case tlsExtKeyShare:
			ch.keyShareData = data
		case tlsExtALPN:
			ch.alpnData = data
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

var chromeGREASEPayloadLens = [4]int{144, 176, 208, 240}

func computeWireV4PayloadLen(rawPTLen int) int {
	minTotal := rawPTLen + 1 + echAuthTagLen
	if minTotal <= 144 {
		var b [1]byte
		_, _ = rand.Read(b[:])
		return chromeGREASEPayloadLens[b[0]&3]
	}
	for _, bucket := range chromeGREASEPayloadLens[1:] {
		if minTotal <= bucket {
			return bucket
		}
	}
	targetCT := minTotal
	if rem := (targetCT - 16) % 32; rem != 0 {
		targetCT += 32 - rem
	}
	return targetCT
}

func reconstructTimestamp24(now time.Time, ts24 uint32) time.Time {
	nowSec := now.Unix()
	nowMod := nowSec & 0x00ffffff
	delta := int64(ts24&0x00ffffff) - nowMod
	if delta >= (1 << 23) {
		delta -= 1 << 24
	} else if delta < -(1 << 23) {
		delta += 1 << 24
	}
	return time.Unix(nowSec+delta, 0)
}

func tryEncodeCompactOrigECH(origECH []byte) (code byte, cfgID byte, enc []byte, payload []byte, ok bool) {
	if len(origECH) < echExtHeaderLen {
		return 0, 0, nil, nil, false
	}
	if origECH[0] != echTypeOuter ||
		binary.BigEndian.Uint16(origECH[1:3]) != echKDFHKDFSHA256 ||
		binary.BigEndian.Uint16(origECH[3:5]) != echAEADAES128GCM ||
		binary.BigEndian.Uint16(origECH[6:8]) != 32 {
		return 0, 0, nil, nil, false
	}
	pLen := int(binary.BigEndian.Uint16(origECH[40:42]))
	if echExtHeaderLen+pLen != len(origECH) {
		return 0, 0, nil, nil, false
	}
	for i, sz := range chromeGREASEPayloadLens {
		if pLen == sz {
			return byte(i), origECH[5], origECH[8:40], origECH[echExtHeaderLen:], true
		}
	}
	return 0, 0, nil, nil, false
}

func decodeCompactOrigECH(code byte, cfgID byte, enc []byte, payload []byte) ([]byte, error) {
	if int(code) >= len(chromeGREASEPayloadLens) || len(enc) != 32 {
		return nil, errors.New("invalid compact origECH metadata")
	}
	pLen := chromeGREASEPayloadLens[code]
	if len(payload) != pLen {
		return nil, errors.New("compact origECH payload length mismatch")
	}
	out := make([]byte, echExtHeaderLen+pLen)
	out[0] = echTypeOuter
	binary.BigEndian.PutUint16(out[1:3], echKDFHKDFSHA256)
	binary.BigEndian.PutUint16(out[3:5], echAEADAES128GCM)
	out[5] = cfgID
	binary.BigEndian.PutUint16(out[6:8], 32)
	copy(out[8:40], enc)
	binary.BigEndian.PutUint16(out[40:42], uint16(pLen))
	copy(out[echExtHeaderLen:], payload)
	return out, nil
}

// MaskECHClientHello rewrites a TLS 1.3 ClientHello with a Wire v4 RFC-9849 ECH-Splice payload
// and an outer cover SNI, binding the full outer ClientHello (with zeroed ECH payload) as AAD.
func MaskECHClientHello(orig []byte, serverPub *ecdh.PublicKey, secret, coverSNI string, target SpliceTarget, userUUID [16]byte, now time.Time) ([]byte, error) {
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
	salt := deriveECHSalt(secret)
	return MaskECHClientHelloParsed(ch, serverPub, serverPub.Bytes(), salt, coverSNI, target, userUUID, now)
}

// MaskECHClientHelloParsed masks a pre-parsed TLS 1.3 ClientHello using precomputed salt and server public key bytes.
func MaskECHClientHelloParsed(ch *ParsedClientHello, serverPub *ecdh.PublicKey, serverPubBytes []byte, salt [32]byte, coverSNI string, target SpliceTarget, userUUID [16]byte, now time.Time) ([]byte, error) {
	sess, err := MaskECHClientHelloSession(ch, serverPub, serverPubBytes, salt, coverSNI, target, userUUID, now)
	if err != nil {
		return nil, err
	}
	return sess.MaskedCH, nil
}

// MaskECHClientHelloSession masks a pre-parsed TLS 1.3 ClientHello and retains ephemeral keys and
// derived authentication/Vision material for 0-RTT in-place REALITY upgrade on TLS 1.2 or HRR targets.
func MaskECHClientHelloSession(chIn *ParsedClientHello, serverPub *ecdh.PublicKey, serverPubBytes []byte, salt [32]byte, coverSNI string, target SpliceTarget, userUUID [16]byte, now time.Time) (*ECHMaskSession, error) {
	if chIn == nil || serverPub == nil || len(serverPubBytes) != 32 {
		return nil, errors.New("invalid ECH-Splice mask parameters")
	}
	if err := validateCoverSNI(coverSNI); err != nil {
		return nil, err
	}
	if err := validateTargetHost(target); err != nil {
		return nil, err
	}
	if !chIn.offersTLS13 {
		return nil, errors.New("ClientHello does not offer TLS 1.3")
	}
	unixSec := now.Unix()
	if unixSec < 0 {
		return nil, errors.New("ECH-Splice timestamp negative")
	}
	// Clone extension slice so we never mutate caller's *ParsedClientHello.
	chCopy := *chIn
	chCopy.extensions = chCopy.extBuf[:0]
	chCopy.extensions = append(chCopy.extensions, chIn.extensions...)
	ch := &chCopy

	var origSNI []byte
	rawSNIIdx := echNoSNIIdx
	if ch.sniExtIdx >= 0 {
		if ch.sniExtIdx >= int(echNoSNIIdx) {
			return nil, errors.New("TLS extension index exceeds Wire v4 limit")
		}
		rawSNIIdx = byte(ch.sniExtIdx)
		origSNI = ch.extensions[ch.sniExtIdx].data
		if len(origSNI) == 0 {
			return nil, errors.New("original SNI extension is empty")
		}
	}

	var flags byte
	if clientOffersCompatibleInPlaceParams(ch) {
		flags |= echFlagInPlaceReality
	}
	if target.Port == 443 {
		flags |= echFlagDefaultPort443
	}
	if ch.sniExtIdx >= 0 && target.AddrType == echAtypDomain && bytes.Equal(origSNI, encodeSNIExtension(target.Domain)) {
		flags |= echFlagSNIMatchesTarget
	}
	var origECH []byte
	var compactCode, compactCfgID byte
	var compactEnc, compactPayload []byte
	if ch.echExtIdx >= 0 {
		flags |= echFlagHasOrigECH
		origECH = ch.extensions[ch.echExtIdx].data
		var ok bool
		if compactCode, compactCfgID, compactEnc, compactPayload, ok = tryEncodeCompactOrigECH(origECH); ok {
			flags |= echFlagCompactOrigECH
		}
	}

	var tokDomain []byte
	if target.AddrType == echAtypDomain {
		if enc, ok := encodeDomainTokenized(target.Domain); ok {
			flags |= echFlagTokenizedDomain
			tokDomain = enc
		}
	}

	userShortID := DeriveECHUserShortID(userUUID)
	ts24 := uint32(unixSec) & 0x00ffffff

	var ptStack [512]byte
	pt := ptStack[:0]
	pt = append(pt, echWireV4Marker|(flags&echFlagMask))
	pt = append(pt, byte(ts24>>16), byte(ts24>>8), byte(ts24))
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], userShortID)
	pt = append(pt, u16[:]...)
	pt = append(pt, target.AddrType)
	switch target.AddrType {
	case echAtypIPv4:
		ip4 := target.IP.As4()
		pt = append(pt, ip4[:]...)
	case echAtypIPv6:
		ip6 := target.IP.As16()
		pt = append(pt, ip6[:]...)
	case echAtypDomain:
		if (flags & echFlagTokenizedDomain) != 0 {
			pt = append(pt, byte(len(tokDomain)))
			pt = append(pt, tokDomain...)
		} else {
			pt = append(pt, byte(len(target.Domain)))
			pt = append(pt, target.Domain...)
		}
	}
	if (flags & echFlagDefaultPort443) == 0 {
		binary.BigEndian.PutUint16(u16[:], target.Port)
		pt = append(pt, u16[:]...)
	}
	pt = append(pt, rawSNIIdx)
	if rawSNIIdx != echNoSNIIdx && (flags&echFlagSNIMatchesTarget) == 0 {
		binary.BigEndian.PutUint16(u16[:], uint16(len(origSNI)))
		pt = append(pt, u16[:]...)
		pt = append(pt, origSNI...)
	}
	if (flags & echFlagHasOrigECH) != 0 {
		if (flags & echFlagCompactOrigECH) != 0 {
			pt = append(pt, compactCode, compactCfgID)
			pt = append(pt, compactEnc...)
			pt = append(pt, compactPayload...)
		} else {
			binary.BigEndian.PutUint16(u16[:], uint16(len(origECH)))
			pt = append(pt, u16[:]...)
			pt = append(pt, origECH...)
		}
	}

	targetCTLen := computeWireV4PayloadLen(len(pt))
	padLen := (targetCTLen - echAuthTagLen) - (len(pt) + 1)
	if padLen < 0 || padLen > 255 {
		return nil, errors.New("unexpected Wire v4 padding length")
	}
	if padLen > 0 {
		oldLen := len(pt)
		need := oldLen + padLen + 1
		if need <= cap(pt) {
			pt = pt[:oldLen+padLen]
			clear(pt[oldLen:])
		} else {
			ext := make([]byte, need)
			copy(ext, pt)
			pt = ext[:oldLen+padLen]
		}
	}
	pt = append(pt, byte(padLen))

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

	ctrStream, macKey, err := deriveECHEtM(shared, salt[:], ephPubBytes, serverPubBytes, cfgID)
	if err != nil {
		return nil, err
	}

	outerSNIData := encodeSNIExtension(coverSNI)
	effectiveSNIIdx := ch.sniExtIdx
	if ch.sniExtIdx >= 0 {
		ch.extensions[ch.sniExtIdx].data = outerSNIData
	} else {
		insertAt := findSyntheticSNIInsertIdx(ch.extensions)
		ch.extensions = insertTLSExtension(ch.extensions, insertAt, tlsExtension{typ: extServerName, data: outerSNIData})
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
		ch.extensions = insertTLSExtension(ch.extensions, echInsertAt, tlsExtension{typ: extECH, data: echExt})
	}

	outer, echDataOffset, err := ch.serializeWithECHOffset()
	if err != nil {
		return nil, err
	}
	var aadStack [2048]byte
	aad, err := buildECHOuterAADInto(aadStack[:], outer, echDataOffset, targetCTLen)
	if err != nil {
		return nil, err
	}
	ctStart := echDataOffset + echExtHeaderLen
	ct := sealECHPayloadEtM(ctrStream, macKey, aad, pt, outer[ctStart:ctStart])
	if len(ct) != targetCTLen {
		return nil, errors.New("unexpected sealed Wire v4 payload length")
	}

	prk, chHash, upgradeTag, err := DeriveInPlaceUpgradeTag(shared, salt[:], outer[5:])
	if err != nil {
		return nil, err
	}
	return &ECHMaskSession{
		MaskedCH:   outer,
		EphPriv:    ephPriv,
		SharedECH:  shared,
		Salt:       salt,
		PRK:        prk,
		CHHash:     chHash,
		UpgradeTag: upgradeTag,
	}, nil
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
) ([]byte, SpliceTarget, uint16, error) {
	if serverPriv == nil || secret == "" {
		return nil, SpliceTarget{}, 0, errors.New("ECH-Splice not configured")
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

type unmaskedECHContext struct {
	maskedCH              []byte
	salt                  [32]byte
	ephPub                [32]byte
	sharedECH             []byte
	sessionID             []byte
	cipherSuites          []byte
	keyShareData          []byte
	alpnData              []byte
	clientSupportsInPlace bool
	upgradeTag            [16]byte
	authKey               [32]byte
	visionUUID            [16]byte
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
) ([]byte, SpliceTarget, uint16, error) {
	restored, target, userShortID, _, err := unmaskECHClientHelloWithContext(raw, serverPriv, serverPubBytes, salt, allowedSNIs, now, maxSkew, replayCheck)
	return restored, target, userShortID, err
}

func unmaskECHClientHelloWithContext(
	raw []byte,
	serverPriv *ecdh.PrivateKey,
	serverPubBytes []byte,
	salt []byte,
	allowedSNIs map[string]bool,
	now time.Time,
	maxSkew time.Duration,
	replayCheck func([32]byte) replayResult,
) ([]byte, SpliceTarget, uint16, *unmaskedECHContext, error) {
	ch, err := parseClientHello(raw)
	if err != nil {
		return nil, SpliceTarget{}, 0, nil, err
	}
	if !ch.offersTLS13 {
		return nil, SpliceTarget{}, 0, nil, errors.New("outer ClientHello does not offer TLS 1.3")
	}
	if ch.sniExtIdx < 0 || ch.echExtIdx < 0 || ch.echExtDataOffset < 0 {
		return nil, SpliceTarget{}, 0, nil, errors.New("missing SNI or ECH extension")
	}
	normSNI := strings.ToLower(strings.TrimSuffix(ch.sni, "."))
	if len(allowedSNIs) > 0 && !allowedSNIs[normSNI] {
		return nil, SpliceTarget{}, 0, nil, fmt.Errorf("outer SNI %q not allowed by REALITY serverNames", ch.sni)
	}

	echData := ch.extensions[ch.echExtIdx].data
	if len(echData) < echExtHeaderLen+echMinPayloadLen {
		return nil, SpliceTarget{}, 0, nil, errors.New("ECH extension too short")
	}
	if echData[0] != echTypeOuter ||
		binary.BigEndian.Uint16(echData[1:3]) != echKDFHKDFSHA256 ||
		binary.BigEndian.Uint16(echData[3:5]) != echAEADAES128GCM ||
		binary.BigEndian.Uint16(echData[6:8]) != 32 {
		return nil, SpliceTarget{}, 0, nil, errors.New("ECH header mismatch")
	}
	cfgID := echData[5]
	var ephPubBytes [32]byte
	copy(ephPubBytes[:], echData[8:40])
	payloadLen := int(binary.BigEndian.Uint16(echData[40:42]))
	if payloadLen < echMinPayloadLen || (payloadLen-16)%32 != 0 || echExtHeaderLen+payloadLen != len(echData) {
		return nil, SpliceTarget{}, 0, nil, errors.New("ECH payload length mismatch")
	}
	ct := echData[echExtHeaderLen:]

	ephPub, err := ecdh.X25519().NewPublicKey(ephPubBytes[:])
	if err != nil {
		return nil, SpliceTarget{}, 0, nil, err
	}
	shared, err := serverPriv.ECDH(ephPub)
	if err != nil {
		return nil, SpliceTarget{}, 0, nil, err
	}

	ctrStream, macKey, err := deriveECHEtM(shared, salt, ephPubBytes[:], serverPubBytes, cfgID)
	if err != nil {
		return nil, SpliceTarget{}, 0, nil, err
	}
	var aadStack [2048]byte
	aad, err := buildECHOuterAADInto(aadStack[:], raw, ch.echExtDataOffset, payloadLen)
	if err != nil {
		return nil, SpliceTarget{}, 0, nil, err
	}
	var ptStack [512]byte
	pt, err := openECHPayloadEtM(ctrStream, macKey, aad, ct, ptStack[:0])
	if err != nil {
		return nil, SpliceTarget{}, 0, nil, err
	}

	// Minimum Wire v4 plaintext: ver_flags(1) + ts24(3) + userShortID(2) + atyp(1) + ipv4(4) + sniIdx(1) + padLen(1) = 13
	if len(pt) < 13 || (pt[0]&echVersionHeaderMask) != echWireV4Marker {
		return nil, SpliceTarget{}, 0, nil, errors.New("invalid ECH payload version or length")
	}
	flags := pt[0] & echFlagMask
	if (flags&echFlagCompactOrigECH) != 0 && (flags&echFlagHasOrigECH) == 0 {
		return nil, SpliceTarget{}, 0, nil, errors.New("invalid compact origECH flag without HasOrigECH")
	}
	ts24 := uint32(pt[1])<<16 | uint32(pt[2])<<8 | uint32(pt[3])
	ts := reconstructTimestamp24(now, ts24)
	if maxSkew > 0 && now.Sub(ts).Abs() > maxSkew {
		return nil, SpliceTarget{}, 0, nil, errECHTimestampSkew
	}
	if replayCheck != nil {
		switch replayCheck(ephPubBytes) {
		case replayDuplicate:
			return nil, SpliceTarget{}, 0, nil, errECHReplayDetected
		case replayFull:
			return nil, SpliceTarget{}, 0, nil, errECHReplayCacheFull
		}
	}

	userShortID := binary.BigEndian.Uint16(pt[4:6])

	pos := 6
	var target SpliceTarget
	target.AddrType = pt[pos]
	pos++
	switch target.AddrType {
	case echAtypIPv4:
		if pos+4 > len(pt) {
			return nil, SpliceTarget{}, 0, nil, errors.New("truncated IPv4 address")
		}
		target.IP = netip.AddrFrom4([4]byte(pt[pos : pos+4]))
		pos += 4
	case echAtypIPv6:
		if pos+16 > len(pt) {
			return nil, SpliceTarget{}, 0, nil, errors.New("truncated IPv6 address")
		}
		target.IP = netip.AddrFrom16([16]byte(pt[pos : pos+16]))
		pos += 16
	case echAtypDomain:
		if pos >= len(pt) {
			return nil, SpliceTarget{}, 0, nil, errors.New("truncated domain length")
		}
		dLen := int(pt[pos])
		pos++
		if dLen == 0 || pos+dLen > len(pt) {
			return nil, SpliceTarget{}, 0, nil, errors.New("invalid domain length")
		}
		if (flags & echFlagTokenizedDomain) != 0 {
			dom, dErr := decodeDomainTokenized(pt[pos : pos+dLen])
			if dErr != nil {
				return nil, SpliceTarget{}, 0, nil, dErr
			}
			target.Domain = dom
		} else {
			target.Domain = string(pt[pos : pos+dLen])
		}
		pos += dLen
	default:
		return nil, SpliceTarget{}, 0, nil, errors.New("invalid atyp")
	}
	if (flags&echFlagTokenizedDomain) != 0 && target.AddrType != echAtypDomain {
		return nil, SpliceTarget{}, 0, nil, errors.New("invalid tokenized domain flag for non-domain target")
	}
	if (flags & echFlagDefaultPort443) != 0 {
		target.Port = 443
	} else {
		if pos+2 > len(pt) {
			return nil, SpliceTarget{}, 0, nil, errors.New("truncated port")
		}
		target.Port = binary.BigEndian.Uint16(pt[pos : pos+2])
		pos += 2
	}
	if err := validateTargetHost(target); err != nil {
		return nil, SpliceTarget{}, 0, nil, err
	}

	if pos >= len(pt) {
		return nil, SpliceTarget{}, 0, nil, errors.New("truncated origSNI index")
	}
	rawSNIIdx := pt[pos]
	pos++
	origSNIIdx := -1
	if rawSNIIdx != echNoSNIIdx {
		origSNIIdx = int(rawSNIIdx)
	}

	var origSNI []byte
	if (flags & echFlagSNIMatchesTarget) != 0 {
		if origSNIIdx < 0 || target.AddrType != echAtypDomain {
			return nil, SpliceTarget{}, 0, nil, errors.New("invalid SNIMatchesTarget flag")
		}
		origSNI = encodeSNIExtension(target.Domain)
	} else if origSNIIdx >= 0 {
		if pos+2 > len(pt) {
			return nil, SpliceTarget{}, 0, nil, errors.New("truncated origSNI length")
		}
		origSNILen := int(binary.BigEndian.Uint16(pt[pos : pos+2]))
		pos += 2
		if origSNILen == 0 || pos+origSNILen > len(pt) {
			return nil, SpliceTarget{}, 0, nil, errors.New("invalid origSNI bytes")
		}
		origSNI = pt[pos : pos+origSNILen]
		pos += origSNILen
	}

	hadOrigECH := (flags & echFlagHasOrigECH) != 0
	var origECH []byte
	if hadOrigECH {
		if (flags & echFlagCompactOrigECH) != 0 {
			if pos+34 > len(pt) {
				return nil, SpliceTarget{}, 0, nil, errors.New("truncated compact origECH header")
			}
			code := pt[pos]
			oCfgID := pt[pos+1]
			oEnc := pt[pos+2 : pos+34]
			pos += 34
			if int(code) >= len(chromeGREASEPayloadLens) {
				return nil, SpliceTarget{}, 0, nil, errors.New("invalid compact origECH code")
			}
			oPayLen := chromeGREASEPayloadLens[code]
			if pos+oPayLen+1 > len(pt) {
				return nil, SpliceTarget{}, 0, nil, errors.New("truncated compact origECH payload")
			}
			var decErr error
			origECH, decErr = decodeCompactOrigECH(code, oCfgID, oEnc, pt[pos:pos+oPayLen])
			if decErr != nil {
				return nil, SpliceTarget{}, 0, nil, decErr
			}
			pos += oPayLen
		} else {
			if pos+2 > len(pt) {
				return nil, SpliceTarget{}, 0, nil, errors.New("truncated origECH length")
			}
			origECHLen := int(binary.BigEndian.Uint16(pt[pos : pos+2]))
			pos += 2
			if pos+origECHLen+1 > len(pt) {
				return nil, SpliceTarget{}, 0, nil, errors.New("truncated origECH data")
			}
			origECH = pt[pos : pos+origECHLen]
			pos += origECHLen
		}
	}

	if pos >= len(pt) {
		return nil, SpliceTarget{}, 0, nil, errors.New("missing trailing padding length")
	}
	padLen := int(pt[len(pt)-1])
	if len(pt)-1-pos != padLen {
		return nil, SpliceTarget{}, 0, nil, errors.New("trailing padding length mismatch")
	}
	for _, b := range pt[pos : len(pt)-1] {
		if b != 0 {
			return nil, SpliceTarget{}, 0, nil, errors.New("non-zero Wire v4 padding byte")
		}
	}

	clientSupportsInPlace := (flags & echFlagInPlaceReality) != 0

	// Save outer metadata slices before mutating ch.extensions below; raw itself is never mutated.
	var echCtx *unmaskedECHContext
	if clientSupportsInPlace && len(shared) == 32 && len(salt) == 32 && clientOffersCompatibleInPlaceParams(ch) {
		var saltArr [32]byte
		copy(saltArr[:], salt)
		echCtx = &unmaskedECHContext{
			maskedCH:              raw,
			salt:                  saltArr,
			ephPub:                ephPubBytes,
			sharedECH:             shared,
			sessionID:             ch.sessionID,
			cipherSuites:          ch.cipherSuites,
			keyShareData:          ch.keyShareData,
			alpnData:              ch.alpnData,
			clientSupportsInPlace: true,
		}
	}

	// Restore ECH extension first so origSNIIdx matches the original extension slice.
	if hadOrigECH {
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
		return nil, SpliceTarget{}, 0, nil, errors.New("SNI extension missing after ECH restore")
	}
	if origSNIIdx == -1 {
		ch.extensions = append(ch.extensions[:curSNIIdx], ch.extensions[curSNIIdx+1:]...)
	} else {
		if curSNIIdx != origSNIIdx {
			return nil, SpliceTarget{}, 0, nil, errors.New("SNI extension index mismatch")
		}
		ch.extensions[curSNIIdx].data = origSNI
	}

	restored, err := ch.serialize()
	if err != nil {
		return nil, SpliceTarget{}, 0, nil, err
	}
	checkCH, err := parseClientHello(restored)
	if err != nil || !checkCH.offersTLS13 {
		return nil, SpliceTarget{}, 0, nil, errors.New("restored ClientHello failed TLS 1.3 verification")
	}

	return restored, target, userShortID, echCtx, nil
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
	verdict, total, _, err := InspectClientFirstWriteParsed(data)
	return verdict, total, err
}

// InspectClientFirstWriteParsed inspects initial client payload and returns the parsed
// ClientHello when the verdict is FirstWriteTLS13 so callers can mask without re-parsing.
func InspectClientFirstWriteParsed(data []byte) (FirstWriteVerdict, int, *ParsedClientHello, error) {
	if len(data) == 0 {
		return FirstWriteNeedMore, 0, nil, nil
	}
	if data[0] != 0x16 {
		return FirstWriteNonTLS, 0, nil, nil
	}
	if len(data) < 5 {
		return FirstWriteNeedMore, 0, nil, nil
	}
	if data[1] != 0x03 || data[2] < 0x01 || data[2] > 0x04 {
		return FirstWriteNonTLS, 0, nil, nil
	}
	n := int(binary.BigEndian.Uint16(data[3:5]))
	if n < 4 || n > 16384 {
		return FirstWriteNonTLS, 0, nil, nil
	}
	total := 5 + n
	if len(data) >= 6 && data[5] != 0x01 {
		return FirstWriteNonTLS, 0, nil, nil
	}
	if len(data) < total {
		return FirstWriteNeedMore, total, nil, nil
	}
	ch, err := parseClientHello(data[:total])
	if err != nil {
		return FirstWriteNonTLS, total, nil, err
	}
	if !ch.offersTLS13 {
		return FirstWriteTLSNon13, total, nil, nil
	}
	if ch.hasPreSharedKey || ch.hasEarlyData {
		return FirstWriteBypassTLS13, total, nil, nil
	}
	return FirstWriteTLS13, total, ch, nil
}

// ReadSpliceServerHello reads from conn until a full ServerHello/Alert is classified or timeout/EOF occurs.
func ReadSpliceServerHello(conn stdnet.Conn, timeout time.Duration) ([]byte, ServerHelloKind, error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = conn.SetReadDeadline(time.Time{}) }()
	}
	shPool := bytespool.Alloc(maxProbeServerHello)
	defer bytespool.Free(shPool)
	shBuf := shPool[:maxProbeServerHello]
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
	out := make([]byte, total)
	copy(out, shBuf[:total])
	return out, kind, rerr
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
	if cap(bufData) < targetTotal {
		grown := make([]byte, len(bufData), targetTotal)
		copy(grown, bufData)
		bufData = grown
	}
	for len(bufData) < targetTotal {
		cur := len(bufData)
		n, err := conn.Read(bufData[cur:targetTotal])
		if n > 0 {
			bufData = bufData[:cur+n]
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
	if len(raw) != 5+recLen || !hasECHExtension(raw) {
		return passThrough()
	}

	now := time.Now()
	origCH, target, userShortID, echCtx, unmaskErr := unmaskECHClientHelloWithContext(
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

	h.serveSpliced(conn, origCH, dest, userShortID, echCtx)
	return nil, true, nil
}

func (h *SpliceHandler) serveSpliced(clientConn net.Conn, origCH []byte, dest net.Destination, userShortID uint16, echCtx *unmaskedECHContext) {
	if h.dispatchFn != nil {
		h.serveSplicedViaDispatcher(clientConn, origCH, dest, userShortID, echCtx)
		return
	}
	h.serveSplicedDirect(clientConn, origCH, dest, echCtx)
}

func (h *SpliceHandler) serveSplicedViaDispatcher(clientConn net.Conn, origCH []byte, dest net.Destination, userShortID uint16, echCtx *unmaskedECHContext) {
	var madeLink atomic.Bool
	dispatchErr := h.dispatchFn(dest, userShortID, clientConn, func(statConn net.Conn, cancel context.CancelFunc) (*session.Inbound, *transport.Link, func()) {
		madeLink.Store(true)
		inbound := &session.Inbound{
			Name:          "reality-ech-splice",
			Conn:          statConn,
			CanSpliceCopy: 2,
		}
		reader := newSplicePrefixReader(origCH, statConn)
		gate := newSpliceGateWriter(statConn, inbound, dest, cancel, echCtx, reader)
		link := &transport.Link{
			Reader: reader,
			Writer: gate,
		}
		cleanup := func() {
			gate.stopTimer()
			reader.finishReady()
			gate.closeConnection()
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

func (h *SpliceHandler) serveSplicedDirect(clientConn net.Conn, origCH []byte, dest net.Destination, echCtx *unmaskedECHContext) {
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
	shPool := bytespool.Alloc(maxProbeServerHello)
	shBuf := shPool[:maxProbeServerHello]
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
	case shHRR, shNonTLS13:
		if canUpgradeInPlace(echCtx) {
			originMB := sliceToMultiBuffer(shBuf[:shTotal])
			bytespool.Free(shPool)
			tlsConn, upErr := UpgradeServerInPlaceREALITY(clientConn, echCtx)
			if upErr != nil {
				buf.ReleaseMulti(originMB)
				xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: in-place upgrade failed for ", dest, ": ", upErr)
				return
			}
			defer tlsConn.Close()
			vr, vw := getInPlaceVisionWrapper()(context.Background(), tlsConn, echCtx.visionUUID[:])
			xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: in-place upgraded ", clientConn.RemoteAddr(), " -> ", dest, " (REALITY+Vision)")
			t1 := func() error {
				defer closeWriteOrClose(targetConn)
				return buf.Copy(vr, buf.NewWriter(targetConn))
			}
			t2 := func() error {
				defer func() { _ = tlsConn.CloseWrite() }()
				if wErr := vw.WriteMultiBuffer(originMB); wErr != nil {
					return wErr
				}
				return buf.Copy(buf.NewReader(targetConn), vw)
			}
			_ = task.Run(context.Background(), t1, t2)
			return
		}
		bytespool.Free(shPool)
		if kind == shNonTLS13 {
			MarkNonTLS13Target(dest)
			xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", dest, " is not TLS 1.3, aborting splice for REALITY fallback (enableXTLS=false)")
		} else {
			xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", dest, " sent HelloRetryRequest, aborting splice without poisoning TLS 1.3 cache")
		}
		return
	case shAlert:
		bytespool.Free(shPool)
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", dest, " sent TLS Alert, aborting splice without poisoning TLS 1.3 cache")
		return
	default:
		bytespool.Free(shPool)
		// Incomplete/EOF/timeout before a ServerHello: abort cleanly without marking nonTLS13.
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", dest, " failed ServerHello read before confirmation")
		return
	}

	_, writeErr := writeAll(clientConn, shBuf[:shTotal])
	bytespool.Free(shPool)
	if writeErr != nil {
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

func sliceToMultiBuffer(p []byte) buf.MultiBuffer {
	if len(p) == 0 {
		return nil
	}
	var mb buf.MultiBuffer
	for len(p) > 0 {
		b := buf.New()
		n, _ := b.Write(p)
		mb = append(mb, b)
		p = p[n:]
	}
	return mb
}

type splicePrefixReader struct {
	prefix         []byte
	conn           net.Conn
	rawReader      buf.Reader
	readyCh        chan struct{}
	readyOnce      sync.Once
	readyClosed    atomic.Bool
	interruptCh    chan struct{}
	interruptOnce  sync.Once
	interrupted    atomic.Bool
	deadlineMu     sync.Mutex
	upgradedReader atomic.Pointer[buf.Reader]
	upgradedConn   atomic.Pointer[InPlaceTLS13Conn]
}

func newSplicePrefixReader(prefix []byte, conn net.Conn) *splicePrefixReader {
	return &splicePrefixReader{
		prefix:      prefix,
		conn:        conn,
		rawReader:   buf.NewReader(conn),
		readyCh:     make(chan struct{}),
		interruptCh: make(chan struct{}),
	}
}

func (r *splicePrefixReader) finishReady() {
	r.readyOnce.Do(func() {
		r.readyClosed.Store(true)
		close(r.readyCh)
	})
}

func (r *splicePrefixReader) setUpgradedAndFinishReady(vr buf.Reader, tc *InPlaceTLS13Conn) bool {
	if r.interrupted.Load() {
		return false
	}
	if tc != nil {
		r.upgradedConn.Store(tc)
	}
	r.upgradedReader.Store(&vr)
	r.finishReady()
	if r.interrupted.Load() {
		if tc != nil {
			tc.Interrupt()
		}
		common.Interrupt(vr)
		return false
	}
	return true
}

func (r *splicePrefixReader) activeReader() buf.Reader {
	if p := r.upgradedReader.Load(); p != nil {
		return *p
	}
	return r.rawReader
}

func (r *splicePrefixReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.interrupted.Load() {
		return nil, io.EOF
	}
	if len(r.prefix) > 0 {
		p := r.prefix
		r.prefix = nil
		return sliceToMultiBuffer(p), nil
	}
	if !r.readyClosed.Load() {
		select {
		case <-r.readyCh:
		case <-r.interruptCh:
			return nil, io.EOF
		}
	}
	if r.interrupted.Load() {
		return nil, io.EOF
	}
	return r.activeReader().ReadMultiBuffer()
}

func (r *splicePrefixReader) HasBuffered() bool {
	if len(r.prefix) > 0 || !r.readyClosed.Load() || r.interrupted.Load() {
		return true
	}
	if r.upgradedReader.Load() != nil {
		// Upgraded connections never splice.
		return true
	}
	if hb, ok := r.rawReader.(interface{ HasBuffered() bool }); ok {
		return hb.HasBuffered()
	}
	return false
}

func (r *splicePrefixReader) ReadMultiBufferTimeout(timeout time.Duration) (buf.MultiBuffer, error) {
	if r.interrupted.Load() {
		return nil, io.EOF
	}
	if len(r.prefix) > 0 {
		return r.ReadMultiBuffer()
	}
	if !r.readyClosed.Load() {
		if timeout > 0 {
			timer := time.NewTimer(timeout)
			select {
			case <-r.readyCh:
				timer.Stop()
			case <-r.interruptCh:
				timer.Stop()
				return nil, io.EOF
			case <-timer.C:
				return nil, buf.ErrReadTimeout
			}
		} else {
			select {
			case <-r.readyCh:
			case <-r.interruptCh:
				return nil, io.EOF
			}
		}
	}
	if r.interrupted.Load() {
		return nil, io.EOF
	}
	ar := r.activeReader()
	if tr, ok := ar.(buf.TimeoutReader); ok {
		return tr.ReadMultiBufferTimeout(timeout)
	}
	var dlConn stdnet.Conn = r.conn
	if tc := r.upgradedConn.Load(); tc != nil {
		dlConn = tc
	}
	if dlConn != nil && timeout > 0 {
		r.deadlineMu.Lock()
		if r.interrupted.Load() {
			r.deadlineMu.Unlock()
			return nil, io.EOF
		}
		_ = dlConn.SetReadDeadline(time.Now().Add(timeout))
		r.deadlineMu.Unlock()
		defer func() {
			r.deadlineMu.Lock()
			if !r.interrupted.Load() {
				_ = dlConn.SetReadDeadline(time.Time{})
			}
			r.deadlineMu.Unlock()
		}()
	}
	mb, err := ar.ReadMultiBuffer()
	if err != nil {
		if r.interrupted.Load() {
			return nil, io.EOF
		}
		var ne stdnet.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil, buf.ErrReadTimeout
		}
	}
	return mb, err
}

func (r *splicePrefixReader) Interrupt() {
	r.interrupted.Store(true)
	r.interruptOnce.Do(func() {
		if r.interruptCh != nil {
			close(r.interruptCh)
		}
	})
	r.deadlineMu.Lock()
	defer r.deadlineMu.Unlock()
	if tc := r.upgradedConn.Load(); tc != nil {
		tc.Interrupt()
	}
	if p := r.upgradedReader.Load(); p != nil {
		common.Interrupt(*p)
	}
	common.Interrupt(r.rawReader)
	if r.conn != nil {
		_ = r.conn.SetReadDeadline(time.Unix(1, 0))
	}
}

type spliceGateWriter struct {
	clientConn     net.Conn
	rawWriter      buf.Writer
	inbound        *session.Inbound
	dest           net.Destination
	cancel         context.CancelFunc
	echCtx         *unmaskedECHContext
	reader         *splicePrefixReader
	timer          *time.Timer
	decided        atomic.Bool
	confirmed      atomic.Bool
	upgraded       atomic.Bool
	interrupted    atomic.Bool
	upgradedMu     sync.Mutex
	upgradedConn   *InPlaceTLS13Conn
	upgradedWriter buf.Writer
	probeBuf       []byte
}

func canUpgradeInPlace(echCtx *unmaskedECHContext) bool {
	if echCtx == nil || !echCtx.clientSupportsInPlace || len(echCtx.sharedECH) != 32 || getInPlaceVisionWrapper() == nil {
		return false
	}
	var ksBuf [8]uint16
	groups := parseClientKeyShareGroups(echCtx.keyShareData, ksBuf[:0])
	_, _, ok := pickInPlaceParams(echCtx.cipherSuites, groups)
	return ok
}

func newSpliceGateWriter(
	clientConn net.Conn,
	inbound *session.Inbound,
	dest net.Destination,
	cancel context.CancelFunc,
	echCtx *unmaskedECHContext,
	reader *splicePrefixReader,
) *spliceGateWriter {
	w := &spliceGateWriter{
		clientConn: clientConn,
		rawWriter:  buf.NewWriter(clientConn),
		inbound:    inbound,
		dest:       dest,
		cancel:     cancel,
		echCtx:     echCtx,
		reader:     reader,
	}
	w.timer = time.AfterFunc(probeServerHelloTimeout, func() {
		if w.decided.CompareAndSwap(false, true) {
			w.cancel()
			_ = w.clientConn.Close()
			if w.reader != nil {
				w.reader.Interrupt()
			}
		}
	})
	return w
}

func (w *spliceGateWriter) stopTimer() {
	if w.timer != nil {
		w.timer.Stop()
	}
}

func (w *spliceGateWriter) confirmSpliced() {
	w.confirmed.Store(true)
	w.echCtx = nil
	xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: spliced ", w.clientConn.RemoteAddr(), " -> ", w.dest, " (TLS 1.3 confirmed)")
	if w.inbound != nil {
		// Set CanSpliceCopy synchronously on responseDone before CopyRawConnIfExist's next iteration,
		// and flip atomic ECHSpliceConfirmed for cross-goroutine uplink splice transitions.
		w.inbound.CanSpliceCopy = 1
		w.inbound.ECHSpliceConfirmed.Store(true)
	}
	if w.reader != nil {
		w.reader.finishReady()
	}
}

func (w *spliceGateWriter) tryUpgradeInPlaceMB(originMB buf.MultiBuffer) (bool, error) {
	echCtx := w.echCtx
	wrapFn := getInPlaceVisionWrapper()
	if !canUpgradeInPlace(echCtx) || wrapFn == nil {
		buf.ReleaseMulti(originMB)
		return false, nil
	}
	if w.interrupted.Load() {
		buf.ReleaseMulti(originMB)
		return true, stdnet.ErrClosed
	}
	if !w.interrupted.Load() {
		_ = w.clientConn.SetWriteDeadline(time.Time{})
	}
	tlsConn, err := upgradeServerInPlaceREALITYCore(w.clientConn, echCtx, true)
	w.echCtx = nil
	if err != nil {
		buf.ReleaseMulti(originMB)
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: in-place upgrade handshake failed for ", w.dest, ": ", err)
		if w.reader != nil {
			w.reader.finishReady()
		}
		w.cancel()
		_ = w.clientConn.Close()
		return true, err
	}
	if w.interrupted.Load() {
		buf.ReleaseMulti(originMB)
		if w.reader != nil {
			w.reader.finishReady()
		}
		w.cancel()
		_ = tlsConn.Close()
		return true, stdnet.ErrClosed
	}
	vr, vw := wrapFn(context.Background(), tlsConn, echCtx.visionUUID[:])
	if w.inbound != nil {
		w.inbound.CanSpliceCopy = 3
	}
	w.upgradedMu.Lock()
	w.upgradedConn = tlsConn
	w.upgradedWriter = vw
	w.upgradedMu.Unlock()
	w.upgraded.Store(true)
	if w.reader != nil && !w.reader.setUpgradedAndFinishReady(vr, tlsConn) {
		buf.ReleaseMulti(originMB)
		w.cancel()
		_ = tlsConn.Close()
		return true, stdnet.ErrClosed
	}
	// Emit 0.5-RTT origin ServerHello+Cert inside Vision coalesced with pending ServerHello..ServerFinished flight.
	if wErr := vw.WriteMultiBuffer(originMB); wErr != nil {
		w.cancel()
		_ = tlsConn.Close()
		return true, wErr
	}
	xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: in-place upgraded ", w.clientConn.RemoteAddr(), " -> ", w.dest, " (REALITY+Vision)")
	return true, nil
}

func (w *spliceGateWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if w.upgraded.Load() {
		return w.upgradedWriter.WriteMultiBuffer(mb)
	}
	if w.confirmed.Load() {
		return w.rawWriter.WriteMultiBuffer(mb)
	}
	if w.decided.Load() {
		buf.ReleaseMulti(mb)
		return io.ErrClosedPipe
	}

	// Zero-copy fast path when the complete ServerHello arrives in the first single buffer.
	if len(w.probeBuf) == 0 && len(mb) == 1 && mb[0].Len() > 0 {
		kind := classifyServerHello(mb[0].Bytes())
		if kind == shTLS13 {
			if !w.decided.CompareAndSwap(false, true) {
				buf.ReleaseMulti(mb)
				return io.ErrClosedPipe
			}
			w.stopTimer()
			if !w.interrupted.Load() {
				_ = w.clientConn.SetWriteDeadline(time.Time{})
			}
			if err := w.rawWriter.WriteMultiBuffer(mb); err != nil {
				w.echCtx = nil
				if w.reader != nil {
					w.reader.finishReady()
				}
				w.cancel()
				return err
			}
			w.confirmSpliced()
			return nil
		}
		if (kind == shHRR || kind == shNonTLS13) && canUpgradeInPlace(w.echCtx) {
			if !w.decided.CompareAndSwap(false, true) {
				buf.ReleaseMulti(mb)
				return io.ErrClosedPipe
			}
			w.stopTimer()
			handled, upErr := w.tryUpgradeInPlaceMB(mb)
			if !handled {
				return io.ErrClosedPipe
			}
			return upErr
		}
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
		if !w.interrupted.Load() {
			_ = w.clientConn.SetWriteDeadline(time.Time{})
		}
		payload := w.probeBuf
		w.probeBuf = nil
		if _, err := writeAll(w.clientConn, payload); err != nil {
			w.echCtx = nil
			if w.reader != nil {
				w.reader.finishReady()
			}
			w.cancel()
			return err
		}
		w.confirmSpliced()
		return nil
	case shHRR, shNonTLS13:
		payload := w.probeBuf
		w.probeBuf = nil
		if canUpgradeInPlace(w.echCtx) {
			if handled, upErr := w.tryUpgradeInPlaceMB(sliceToMultiBuffer(payload)); handled {
				return upErr
			}
		}
		w.echCtx = nil
		if w.reader != nil {
			w.reader.finishReady()
		}
		if kind == shNonTLS13 {
			MarkNonTLS13Target(w.dest)
			xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", w.dest, " is not TLS 1.3, aborting splice for REALITY fallback (enableXTLS=false)")
		} else {
			xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", w.dest, " sent HelloRetryRequest, aborting splice without poisoning TLS 1.3 cache")
		}
		w.cancel()
		_ = w.clientConn.Close()
		return io.ErrClosedPipe
	case shAlert:
		w.probeBuf = nil
		w.echCtx = nil
		if w.reader != nil {
			w.reader.finishReady()
		}
		xrayerrors.LogInfo(context.Background(), "REALITY ECH-Splice: target ", w.dest, " sent TLS Alert, aborting splice without poisoning TLS 1.3 cache")
		w.cancel()
		_ = w.clientConn.Close()
		return io.ErrClosedPipe
	default:
		w.probeBuf = nil
		w.echCtx = nil
		if w.reader != nil {
			w.reader.finishReady()
		}
		w.cancel()
		_ = w.clientConn.Close()
		return io.ErrClosedPipe
	}
}

func (w *spliceGateWriter) closeConnection() {
	if w.upgraded.Load() {
		w.upgradedMu.Lock()
		tc := w.upgradedConn
		w.upgradedMu.Unlock()
		if tc != nil {
			_ = tc.Close()
			return
		}
	}
	_ = w.clientConn.Close()
}

func (w *spliceGateWriter) Close() error {
	wasUndecided := w.decided.CompareAndSwap(false, true)
	if wasUndecided {
		w.stopTimer()
	}
	if w.upgraded.Load() {
		w.upgradedMu.Lock()
		tc := w.upgradedConn
		w.upgradedMu.Unlock()
		if tc != nil {
			_ = tc.CloseWrite()
			return nil
		}
	}
	_ = common.Close(w.rawWriter)
	if !w.confirmed.Load() {
		w.cancel()
		_ = w.clientConn.Close()
		if wasUndecided && w.reader != nil {
			w.reader.Interrupt()
		}
		return nil
	}
	closeWriteOrClose(w.clientConn)
	return nil
}

func (w *spliceGateWriter) Interrupt() {
	w.interrupted.Store(true)
	if w.decided.CompareAndSwap(false, true) {
		w.stopTimer()
	}
	if w.upgraded.Load() {
		w.upgradedMu.Lock()
		tc := w.upgradedConn
		w.upgradedMu.Unlock()
		if tc != nil {
			tc.Interrupt()
		}
	}
	if w.reader != nil {
		w.reader.Interrupt()
		w.reader.finishReady()
	}
	w.cancel()
	common.Interrupt(w.rawWriter)
	w.closeConnection()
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

func (c *PrefixConn) WriteTo(w io.Writer) (int64, error) {
	var total int64
	if !c.prefixDone.Load() {
		c.mu.Lock()
		var pending []byte
		if c.off < len(c.prefix) {
			pending = c.prefix[c.off:]
		}
		c.prefix = nil
		c.off = 0
		c.prefixDone.Store(true)
		c.mu.Unlock()
		if len(pending) > 0 {
			n, err := writeAll(w, pending)
			total += int64(n)
			if err != nil {
				return total, err
			}
		}
	}
	n, err := io.Copy(w, c.Conn)
	return total + n, err
}

func (c *PrefixConn) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(c.Conn, r)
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
