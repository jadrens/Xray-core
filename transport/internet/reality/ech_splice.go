package reality

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync"
	"time"

	goreality "github.com/xtls/reality"
	xrayerrors "github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/net"
)

const (
	tlsRecordHandshake      = 0x16
	tlsHandshakeClientHello = 0x01
	tlsHandshakeServerHello = 0x02

	extServerName        = 0x0000
	extPreSharedKey      = 0x0029
	extSupportedVersions = 0x002b
	extECH               = 0xfe0d

	tlsVersion13     = 0x0304
	maxTLSRecordLen  = 16384
	echWireVersion   = 0x01
	echTypeOuter     = 0x00
	echKDFHKDFSHA256 = 0x0001
	echAEADAES256GCM = 0x0002
	echEphKeyLen     = 32

	echAtypIPv4   = 1
	echAtypDomain = 2
	echAtypIPv6   = 3

	defaultSpliceSkew   = 30 * time.Second
	minSpliceSkew       = 5 * time.Second
	maxReplayEntries    = 8192
	nonTLS13CacheTTL    = 10 * time.Minute
	maxNonTLS13Entries  = 4096
	spliceReadTimeout   = 10 * time.Second
	spliceTargetTimeout = 10 * time.Second
)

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
		return net.Destination{}, errors.New("invalid target port 0")
	}
	port := net.Port(t.Port)
	switch t.AddrType {
	case echAtypIPv4:
		if !t.IP.Is4() {
			return net.Destination{}, errors.New("expected IPv4 target")
		}
		return net.TCPDestination(net.IPAddress(t.IP.AsSlice()), port), nil
	case echAtypIPv6:
		if !t.IP.Is6() {
			return net.Destination{}, errors.New("expected IPv6 target")
		}
		return net.TCPDestination(net.IPAddress(t.IP.AsSlice()), port), nil
	case echAtypDomain:
		if t.Domain == "" {
			return net.Destination{}, errors.New("empty domain target")
		}
		return net.TCPDestination(net.ParseAddress(t.Domain), port), nil
	default:
		return net.Destination{}, fmt.Errorf("unsupported atyp %d", t.AddrType)
	}
}

// SpliceDialFunc dials an outbound stream for a decoded ECH-Splice destination.
type SpliceDialFunc func(ctx context.Context, dest net.Destination) (io.ReadWriteCloser, error)

type spliceDialerContextKey struct{}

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

type nonTLS13CacheStore struct {
	mu      sync.Mutex
	entries map[string]time.Time
}

var globalNonTLS13Cache = &nonTLS13CacheStore{
	entries: make(map[string]time.Time),
}

func targetCacheKey(dest net.Destination) string {
	if !dest.IsValid() || dest.Address == nil {
		return ""
	}
	var host string
	switch dest.Address.Family() {
	case net.AddressFamilyIPv4, net.AddressFamilyIPv6:
		if ip, ok := netip.AddrFromSlice(dest.Address.IP()); ok {
			host = ip.Unmap().String()
		} else {
			host = dest.Address.String()
		}
	case net.AddressFamilyDomain:
		host = strings.ToLower(strings.TrimSuffix(dest.Address.Domain(), "."))
	default:
		host = strings.ToLower(dest.Address.String())
	}
	if host == "" {
		return ""
	}
	return fmt.Sprintf("%s:%d", host, dest.Port.Value())
}

// MarkNonTLS13Target records a target that failed TLS 1.3 verification during splice.
func MarkNonTLS13Target(dest net.Destination) {
	key := targetCacheKey(dest)
	if key == "" {
		return
	}
	now := time.Now()
	globalNonTLS13Cache.mu.Lock()
	defer globalNonTLS13Cache.mu.Unlock()
	if len(globalNonTLS13Cache.entries) >= maxNonTLS13Entries {
		for k, exp := range globalNonTLS13Cache.entries {
			if now.After(exp) {
				delete(globalNonTLS13Cache.entries, k)
			}
		}
		if len(globalNonTLS13Cache.entries) >= maxNonTLS13Entries {
			for k := range globalNonTLS13Cache.entries {
				delete(globalNonTLS13Cache.entries, k)
				break
			}
		}
	}
	globalNonTLS13Cache.entries[key] = now.Add(nonTLS13CacheTTL)
}

// IsNonTLS13Target checks whether a target was recently marked as non-TLS1.3.
func IsNonTLS13Target(dest net.Destination) bool {
	key := targetCacheKey(dest)
	if key == "" {
		return false
	}
	now := time.Now()
	globalNonTLS13Cache.mu.Lock()
	defer globalNonTLS13Cache.mu.Unlock()
	exp, ok := globalNonTLS13Cache.entries[key]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(globalNonTLS13Cache.entries, key)
		return false
	}
	return true
}

type tlsExtension struct {
	typ  uint16
	data []byte
}

type parsedClientHello struct {
	recordVer    [2]byte
	legacyVer    [2]byte
	random       [32]byte
	sessionID    []byte
	cipherSuites []byte
	compression  []byte
	extensions   []tlsExtension
	sni          string
	sniExtIdx    int
	echExtIdx    int
	offersTLS13  bool
}

func parseClientHello(rec []byte) (*parsedClientHello, error) {
	if len(rec) < 5+4+2+32+1+2+1+2 {
		return nil, errors.New("record too short for ClientHello")
	}
	if rec[0] != tlsRecordHandshake {
		return nil, errors.New("not a TLS handshake record")
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	if 5+recLen != len(rec) {
		return nil, errors.New("record length mismatch")
	}
	body := rec[5:]
	if len(body) < 4 || body[0] != tlsHandshakeClientHello {
		return nil, errors.New("not a ClientHello handshake message")
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if 4+hsLen != len(body) {
		return nil, errors.New("handshake length mismatch")
	}
	p := body[4:]
	off := 0
	if len(p) < 2+32+1 {
		return nil, errors.New("ClientHello body truncated")
	}
	out := &parsedClientHello{
		recordVer: [2]byte{rec[1], rec[2]},
		legacyVer: [2]byte{p[0], p[1]},
		sniExtIdx: -1,
		echExtIdx: -1,
	}
	off += 2
	copy(out.random[:], p[off:off+32])
	off += 32

	sidLen := int(p[off])
	off++
	if off+sidLen+2 > len(p) {
		return nil, errors.New("ClientHello session_id truncated")
	}
	out.sessionID = append([]byte(nil), p[off:off+sidLen]...)
	off += sidLen

	csLen := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2
	if csLen == 0 || csLen%2 != 0 || off+csLen+1 > len(p) {
		return nil, errors.New("ClientHello cipher_suites invalid")
	}
	out.cipherSuites = append([]byte(nil), p[off:off+csLen]...)
	off += csLen

	compLen := int(p[off])
	off++
	if compLen == 0 || off+compLen+2 > len(p) {
		return nil, errors.New("ClientHello compression truncated")
	}
	out.compression = append([]byte(nil), p[off:off+compLen]...)
	off += compLen

	extsLen := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2
	if off+extsLen != len(p) {
		return nil, errors.New("ClientHello extensions length mismatch")
	}
	extBytes := p[off:]
	for len(extBytes) > 0 {
		if len(extBytes) < 4 {
			return nil, errors.New("ClientHello extension header truncated")
		}
		typ := binary.BigEndian.Uint16(extBytes[0:2])
		dLen := int(binary.BigEndian.Uint16(extBytes[2:4]))
		if 4+dLen > len(extBytes) {
			return nil, errors.New("ClientHello extension data truncated")
		}
		data := append([]byte(nil), extBytes[4:4+dLen]...)
		idx := len(out.extensions)
		out.extensions = append(out.extensions, tlsExtension{typ: typ, data: data})

		switch typ {
		case extServerName:
			if out.sniExtIdx >= 0 {
				return nil, errors.New("duplicate SNI extension")
			}
			sni, err := parseSNIExtension(data)
			if err != nil {
				return nil, err
			}
			out.sni = sni
			out.sniExtIdx = idx
		case extECH:
			if out.echExtIdx >= 0 {
				return nil, errors.New("duplicate ECH extension")
			}
			out.echExtIdx = idx
		case extSupportedVersions:
			if len(data) >= 3 && int(data[0])+1 == len(data) && (len(data)-1)%2 == 0 {
				for i := 1; i+1 < len(data); i += 2 {
					if binary.BigEndian.Uint16(data[i:i+2]) == tlsVersion13 {
						out.offersTLS13 = true
						break
					}
				}
			}
		}
		extBytes = extBytes[4+dLen:]
	}
	return out, nil
}

func parseSNIExtension(data []byte) (string, error) {
	if len(data) < 5 {
		return "", errors.New("SNI extension too short")
	}
	listLen := int(binary.BigEndian.Uint16(data[0:2]))
	if listLen+2 != len(data) || data[2] != 0x00 {
		return "", errors.New("unsupported SNI extension")
	}
	nameLen := int(binary.BigEndian.Uint16(data[3:5]))
	if 5+nameLen != len(data) {
		return "", errors.New("SNI host_name length mismatch")
	}
	return string(data[5:]), nil
}

func encodeSNIExtension(host string) []byte {
	b := make([]byte, 5+len(host))
	binary.BigEndian.PutUint16(b[0:2], uint16(3+len(host)))
	b[2] = 0x00
	binary.BigEndian.PutUint16(b[3:5], uint16(len(host)))
	copy(b[5:], host)
	return b
}

func (ch *parsedClientHello) serialize() ([]byte, error) {
	var exts bytes.Buffer
	for _, ext := range ch.extensions {
		if len(ext.data) > 65535 {
			return nil, errors.New("extension too large")
		}
		var hdr [4]byte
		binary.BigEndian.PutUint16(hdr[0:2], ext.typ)
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(ext.data)))
		exts.Write(hdr[:])
		exts.Write(ext.data)
	}
	if exts.Len() > 65535 {
		return nil, errors.New("extensions overflow")
	}

	var hsBody bytes.Buffer
	hsBody.Write(ch.legacyVer[:])
	hsBody.Write(ch.random[:])
	hsBody.WriteByte(byte(len(ch.sessionID)))
	hsBody.Write(ch.sessionID)
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], uint16(len(ch.cipherSuites)))
	hsBody.Write(u16[:])
	hsBody.Write(ch.cipherSuites)
	hsBody.WriteByte(byte(len(ch.compression)))
	hsBody.Write(ch.compression)
	binary.BigEndian.PutUint16(u16[:], uint16(exts.Len()))
	hsBody.Write(u16[:])
	hsBody.Write(exts.Bytes())

	hsLen := hsBody.Len()
	recLen := 4 + hsLen
	if recLen > maxTLSRecordLen {
		return nil, fmt.Errorf("ClientHello too large (%d > %d)", recLen, maxTLSRecordLen)
	}
	out := make([]byte, 5+recLen)
	out[0] = tlsRecordHandshake
	out[1], out[2] = ch.recordVer[0], ch.recordVer[1]
	binary.BigEndian.PutUint16(out[3:5], uint16(recLen))
	out[5] = tlsHandshakeClientHello
	out[6] = byte(hsLen >> 16)
	out[7] = byte(hsLen >> 8)
	out[8] = byte(hsLen)
	copy(out[9:], hsBody.Bytes())
	return out, nil
}

func echConfigIDFromSecret(secret string) byte {
	h := hmaclessSHA256("reality-ech-config-id", []byte(secret))
	return h[0]
}

func hmaclessSHA256(prefix string, data []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(prefix))
	h.Write(data)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func deriveECHKeyNonce(shared, ephPub, serverPub, echHeader []byte, secret string) ([32]byte, [12]byte) {
	salt := hmaclessSHA256("reality-ech-splice-v1", []byte(secret))

	prkMac := hmac.New(sha256.New, salt[:])
	prkMac.Write(shared)
	prk := prkMac.Sum(nil)

	var info bytes.Buffer
	info.WriteString("reality-ech-splice-v1")
	info.Write(ephPub)
	info.Write(serverPub)
	info.Write(echHeader)

	t1Mac := hmac.New(sha256.New, prk)
	t1Mac.Write(info.Bytes())
	t1Mac.Write([]byte{0x01})
	t1 := t1Mac.Sum(nil)

	t2Mac := hmac.New(sha256.New, prk)
	t2Mac.Write(t1)
	t2Mac.Write(info.Bytes())
	t2Mac.Write([]byte{0x02})
	t2 := t2Mac.Sum(nil)

	var key [32]byte
	var nonce [12]byte
	copy(key[:], t1)
	copy(nonce[:], t2[:12])
	return key, nonce
}

func buildECHAAD(coverSNI string, echHeader []byte) []byte {
	aad := make([]byte, len(coverSNI)+1+len(echHeader))
	copy(aad, coverSNI)
	aad[len(coverSNI)] = 0x00
	copy(aad[len(coverSNI)+1:], echHeader)
	return aad
}

func sealAES256GCM(key [32]byte, nonce [12]byte, aad, pt []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce[:], pt, aad), nil
}

func openAES256GCM(key [32]byte, nonce [12]byte, aad, ct []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce[:], ct, aad)
}

func validateTargetHost(target SpliceTarget) error {
	if target.Port == 0 {
		return errors.New("invalid target port 0")
	}
	switch target.AddrType {
	case echAtypIPv4:
		if !target.IP.Is4() {
			return errors.New("invalid IPv4 target")
		}
		if isFakeIP(target.IP) {
			return errors.New("refusing unresolved FakeIPv4 target")
		}
	case echAtypIPv6:
		if !target.IP.Is6() {
			return errors.New("invalid IPv6 target")
		}
		if isFakeIP(target.IP) {
			return errors.New("refusing unresolved FakeIPv6 target")
		}
	case echAtypDomain:
		d := target.Domain
		if len(d) == 0 || len(d) > 255 {
			return errors.New("invalid domain length")
		}
		if ip, err := netip.ParseAddr(d); err == nil && isFakeIP(ip) {
			return errors.New("refusing FakeIP string in domain target")
		}
		for i := 0; i < len(d); i++ {
			c := d[i]
			if c <= 0x20 || c >= 0x7f {
				return errors.New("invalid character in target domain")
			}
		}
	default:
		return fmt.Errorf("unknown atyp %d", target.AddrType)
	}
	return nil
}

var (
	fakeIP4Prefix = netip.MustParsePrefix("198.18.0.0/15")
	fakeIP6Prefix = netip.MustParsePrefix("fc00::/7")
)

func isFakeIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.Is4() {
		return fakeIP4Prefix.Contains(ip)
	}
	return fakeIP6Prefix.Contains(ip)
}

// MaskECHClientHello masks a TLS 1.3 ClientHello into a cover ClientHello carrying
// encrypted target routing metadata inside the TLS ECH (0xfe0d) extension.
func MaskECHClientHello(orig []byte, serverPub *ecdh.PublicKey, secret, coverSNI string, target SpliceTarget, now time.Time) ([]byte, error) {
	if secret == "" || serverPub == nil || coverSNI == "" || len(coverSNI) > 255 {
		return nil, errors.New("invalid ECH-Splice mask parameters")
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
	if len(ch.sni) > 255 {
		return nil, errors.New("original SNI too long")
	}
	origSNIIdx := int16(ch.sniExtIdx)
	origSNI := ch.sni
	if origSNIIdx < 0 {
		origSNIIdx = -1
		origSNI = ""
	}

	hadOrigECH := byte(0)
	var origECHData []byte
	if ch.echExtIdx >= 0 {
		hadOrigECH = 1
		origECHData = ch.extensions[ch.echExtIdx].data
		if len(origECHData) > 65535 {
			return nil, errors.New("original ECH extension too large")
		}
	}

	var pt bytes.Buffer
	pt.WriteByte(echWireVersion)
	var u64 [8]byte
	binary.BigEndian.PutUint64(u64[:], uint64(now.Unix()))
	pt.Write(u64[:])
	var u16 [2]byte
	binary.BigEndian.PutUint16(u16[:], target.Port)
	pt.Write(u16[:])
	pt.WriteByte(target.AddrType)
	switch target.AddrType {
	case echAtypIPv4:
		a4 := target.IP.As4()
		pt.Write(a4[:])
	case echAtypIPv6:
		a16 := target.IP.As16()
		pt.Write(a16[:])
	case echAtypDomain:
		pt.WriteByte(byte(len(target.Domain)))
		pt.WriteString(target.Domain)
	}
	binary.BigEndian.PutUint16(u16[:], uint16(origSNIIdx))
	pt.Write(u16[:])
	pt.WriteByte(byte(len(origSNI)))
	pt.WriteString(origSNI)
	pt.WriteByte(hadOrigECH)
	binary.BigEndian.PutUint16(u16[:], uint16(len(origECHData)))
	pt.Write(u16[:])
	pt.Write(origECHData)

	var padLenBuf [1]byte
	if _, err := rand.Read(padLenBuf[:]); err != nil {
		return nil, err
	}
	padLen := int(padLenBuf[0] & 0x1f) // 0..31 bytes random padding
	pt.WriteByte(byte(padLen))
	if padLen > 0 {
		pad := make([]byte, padLen)
		if _, err := rand.Read(pad); err != nil {
			return nil, err
		}
		pt.Write(pad)
	}

	ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := ephPriv.ECDH(serverPub)
	if err != nil {
		return nil, err
	}

	var echHeader [8]byte
	echHeader[0] = echTypeOuter
	binary.BigEndian.PutUint16(echHeader[1:3], echKDFHKDFSHA256)
	binary.BigEndian.PutUint16(echHeader[3:5], echAEADAES256GCM)
	echHeader[5] = echConfigIDFromSecret(secret)
	binary.BigEndian.PutUint16(echHeader[6:8], echEphKeyLen)

	key, nonce := deriveECHKeyNonce(shared, ephPriv.PublicKey().Bytes(), serverPub.Bytes(), echHeader[:], secret)
	aad := buildECHAAD(coverSNI, echHeader[:])
	payload, err := sealAES256GCM(key, nonce, aad, pt.Bytes())
	if err != nil {
		return nil, err
	}

	echExt := make([]byte, 8+echEphKeyLen+2+len(payload))
	copy(echExt[0:8], echHeader[:])
	copy(echExt[8:8+echEphKeyLen], ephPriv.PublicKey().Bytes())
	binary.BigEndian.PutUint16(echExt[8+echEphKeyLen:8+echEphKeyLen+2], uint16(len(payload)))
	copy(echExt[8+echEphKeyLen+2:], payload)

	if ch.sniExtIdx >= 0 {
		ch.extensions[ch.sniExtIdx].data = encodeSNIExtension(coverSNI)
	} else {
		// Insert synthetic SNI at index 0; if echExtIdx existed, shift its index.
		sniExt := tlsExtension{typ: extServerName, data: encodeSNIExtension(coverSNI)}
		ch.extensions = append([]tlsExtension{sniExt}, ch.extensions...)
		if ch.echExtIdx >= 0 {
			ch.echExtIdx++
		}
	}

	if ch.echExtIdx >= 0 {
		ch.extensions[ch.echExtIdx].data = echExt
	} else if n := len(ch.extensions); n > 0 && ch.extensions[n-1].typ == extPreSharedKey {
		last := ch.extensions[n-1]
		ch.extensions = append(ch.extensions[:n-1], tlsExtension{typ: extECH, data: echExt}, last)
	} else {
		ch.extensions = append(ch.extensions, tlsExtension{typ: extECH, data: echExt})
	}

	return ch.serialize()
}

// UnmaskECHClientHello authenticates and unmasks a masked outer ClientHello.
func UnmaskECHClientHello(
	outer []byte,
	serverPriv *ecdh.PrivateKey,
	secret string,
	serverNames map[string]bool,
	now time.Time,
	maxSkew time.Duration,
	seen func([32]byte) bool,
) ([]byte, SpliceTarget, error) {
	if secret == "" || serverPriv == nil {
		return nil, SpliceTarget{}, errors.New("ECH-Splice not configured")
	}
	ch, err := parseClientHello(outer)
	if err != nil {
		return nil, SpliceTarget{}, err
	}
	if !ch.offersTLS13 {
		return nil, SpliceTarget{}, errors.New("outer ClientHello does not offer TLS 1.3")
	}
	if ch.sniExtIdx < 0 || ch.echExtIdx < 0 {
		return nil, SpliceTarget{}, errors.New("missing SNI or ECH extension")
	}
	if !matchRealityServerName(ch.sni, serverNames) {
		return nil, SpliceTarget{}, fmt.Errorf("outer SNI %q not allowed by REALITY serverNames", ch.sni)
	}

	extData := ch.extensions[ch.echExtIdx].data
	if len(extData) < 8+echEphKeyLen+2+16 {
		return nil, SpliceTarget{}, errors.New("ECH extension too short")
	}
	echHeader := extData[0:8]
	if echHeader[0] != echTypeOuter ||
		binary.BigEndian.Uint16(echHeader[1:3]) != echKDFHKDFSHA256 ||
		binary.BigEndian.Uint16(echHeader[3:5]) != echAEADAES256GCM ||
		echHeader[5] != echConfigIDFromSecret(secret) ||
		binary.BigEndian.Uint16(echHeader[6:8]) != echEphKeyLen {
		return nil, SpliceTarget{}, errors.New("ECH header mismatch")
	}

	var ephBytes [32]byte
	copy(ephBytes[:], extData[8:8+echEphKeyLen])
	payloadLen := int(binary.BigEndian.Uint16(extData[8+echEphKeyLen : 8+echEphKeyLen+2]))
	payload := extData[8+echEphKeyLen+2:]
	if payloadLen != len(payload) || payloadLen < 16 {
		return nil, SpliceTarget{}, errors.New("ECH payload length mismatch")
	}

	ephPub, err := ecdh.X25519().NewPublicKey(ephBytes[:])
	if err != nil {
		return nil, SpliceTarget{}, err
	}
	shared, err := serverPriv.ECDH(ephPub)
	if err != nil {
		return nil, SpliceTarget{}, err
	}
	key, nonce := deriveECHKeyNonce(shared, ephBytes[:], serverPriv.PublicKey().Bytes(), echHeader, secret)
	aad := buildECHAAD(ch.sni, echHeader)
	pt, err := openAES256GCM(key, nonce, aad, payload)
	if err != nil {
		return nil, SpliceTarget{}, errors.New("ECH AEAD authentication failed")
	}

	// Minimum plaintext: ver(1)+ts(8)+port(2)+atyp(1)+addr(>=2)+origSNIIdx(2)+origSNILen(1)+hadOrigECH(1)+origECHLen(2)+padLen(1) = 21 bytes
	if len(pt) < 21 || pt[0] != echWireVersion {
		return nil, SpliceTarget{}, errors.New("invalid ECH payload version or length")
	}
	off := 1
	ts := int64(binary.BigEndian.Uint64(pt[off : off+8]))
	off += 8
	delta := now.Sub(time.Unix(ts, 0))
	if delta < -maxSkew || delta > maxSkew {
		return nil, SpliceTarget{}, errors.New("ECH timestamp out of window")
	}
	if seen != nil && seen(ephBytes) {
		return nil, SpliceTarget{}, errors.New("replayed ECH ephemeral key")
	}

	var target SpliceTarget
	target.Port = binary.BigEndian.Uint16(pt[off : off+2])
	off += 2
	target.AddrType = pt[off]
	off++
	switch target.AddrType {
	case echAtypIPv4:
		if off+4 > len(pt) {
			return nil, SpliceTarget{}, errors.New("truncated IPv4 address")
		}
		target.IP = netip.AddrFrom4([4]byte(pt[off : off+4]))
		off += 4
	case echAtypIPv6:
		if off+16 > len(pt) {
			return nil, SpliceTarget{}, errors.New("truncated IPv6 address")
		}
		target.IP = netip.AddrFrom16([16]byte(pt[off : off+16]))
		off += 16
	case echAtypDomain:
		if off+1 > len(pt) {
			return nil, SpliceTarget{}, errors.New("truncated domain length")
		}
		dLen := int(pt[off])
		off++
		if dLen == 0 || off+dLen > len(pt) {
			return nil, SpliceTarget{}, errors.New("invalid domain length")
		}
		target.Domain = string(pt[off : off+dLen])
		off += dLen
	default:
		return nil, SpliceTarget{}, errors.New("invalid atyp")
	}
	if err := validateTargetHost(target); err != nil {
		return nil, SpliceTarget{}, err
	}

	if off+3 > len(pt) {
		return nil, SpliceTarget{}, errors.New("truncated origSNI metadata")
	}
	origSNIIdx := int16(binary.BigEndian.Uint16(pt[off : off+2]))
	off += 2
	origSNILen := int(pt[off])
	off++
	if off+origSNILen+4 > len(pt) {
		return nil, SpliceTarget{}, errors.New("truncated origSNI bytes")
	}
	origSNI := string(pt[off : off+origSNILen])
	off += origSNILen

	if origSNIIdx == -1 && origSNILen != 0 {
		return nil, SpliceTarget{}, errors.New("non-empty SNI with origSNIIdx == -1")
	}

	hadOrigECH := pt[off]
	off++
	origECHLen := int(binary.BigEndian.Uint16(pt[off : off+2]))
	off += 2
	if hadOrigECH == 0 && origECHLen != 0 {
		return nil, SpliceTarget{}, errors.New("non-empty origECH with hadOrigECH == 0")
	}
	if off+origECHLen+1 > len(pt) {
		return nil, SpliceTarget{}, errors.New("truncated origECH data")
	}
	origECHData := pt[off : off+origECHLen]
	off += origECHLen

	padLen := int(pt[off])
	off++
	if off+padLen != len(pt) {
		return nil, SpliceTarget{}, errors.New("trailing padding length mismatch")
	}

	// Restore ECH extension first, while indices are still aligned.
	if hadOrigECH == 1 {
		ch.extensions[ch.echExtIdx].data = append([]byte(nil), origECHData...)
	} else {
		ch.extensions = append(ch.extensions[:ch.echExtIdx], ch.extensions[ch.echExtIdx+1:]...)
		if ch.sniExtIdx > ch.echExtIdx {
			ch.sniExtIdx--
		}
	}

	// Restore or remove SNI extension.
	if origSNIIdx == -1 {
		ch.extensions = append(ch.extensions[:ch.sniExtIdx], ch.extensions[ch.sniExtIdx+1:]...)
	} else {
		if int(origSNIIdx) != ch.sniExtIdx {
			// When client added synthetic SNI only if missing, origSNIIdx should match sniExtIdx.
			// Allow exact restoration even if an intervening extension moved sniExtIdx? No, origSNIIdx was recorded before Mask.
			// If origCH had no ECH, ECH was appended right before PSK, after SNI; removing ECH keeps sniExtIdx == origSNIIdx.
			return nil, SpliceTarget{}, errors.New("SNI extension index mismatch")
		}
		ch.extensions[ch.sniExtIdx].data = encodeSNIExtension(origSNI)
	}

	orig, err := ch.serialize()
	if err != nil {
		return nil, SpliceTarget{}, err
	}
	verified, err := parseClientHello(orig)
	if err != nil || !verified.offersTLS13 {
		return nil, SpliceTarget{}, errors.New("restored ClientHello failed TLS 1.3 verification")
	}
	return orig, target, nil
}

func matchRealityServerName(sni string, serverNames map[string]bool) bool {
	if len(serverNames) == 0 || serverNames[""] || serverNames["*"] {
		return true
	}
	if serverNames[sni] {
		return true
	}
	lower := strings.ToLower(sni)
	return serverNames[lower]
}

// IsTLS13ServerHello returns true iff rec is a valid ServerHello handshake record
// negotiating TLS 1.3 (supported_versions == 0x0304).
func IsTLS13ServerHello(rec []byte) bool {
	if len(rec) < 5+4+2+32+1+2+1 {
		return false
	}
	if rec[0] != tlsRecordHandshake {
		return false
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	if 5+recLen > len(rec) {
		return false
	}
	body := rec[5 : 5+recLen]
	if len(body) < 4 || body[0] != tlsHandshakeServerHello {
		return false
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if 4+hsLen != len(body) {
		return false
	}
	p := body[4:]
	off := 2 + 32
	if off >= len(p) {
		return false
	}
	sidLen := int(p[off])
	off += 1 + sidLen + 2 + 1
	if off+2 > len(p) {
		return false
	}
	extsLen := int(binary.BigEndian.Uint16(p[off : off+2]))
	off += 2
	if off+extsLen != len(p) {
		return false
	}
	extBytes := p[off:]
	for len(extBytes) >= 4 {
		typ := binary.BigEndian.Uint16(extBytes[0:2])
		dLen := int(binary.BigEndian.Uint16(extBytes[2:4]))
		if 4+dLen > len(extBytes) {
			return false
		}
		if typ == extSupportedVersions && dLen == 2 && binary.BigEndian.Uint16(extBytes[4:6]) == tlsVersion13 {
			return true
		}
		extBytes = extBytes[4+dLen:]
	}
	return false
}

// SpliceHandler intercepts incoming REALITY connections to handle opt-in ECH-Splice sessions.
type SpliceHandler struct {
	secret      string
	serverPriv  *ecdh.PrivateKey
	serverNames map[string]bool
	maxSkew     time.Duration
	dialFn      SpliceDialFunc

	replayMu sync.Mutex
	replay   map[[32]byte]time.Time
}

// NewSpliceHandler returns nil unless cfg enables SpliceSecret.
func NewSpliceHandler(cfg *Config, realityCfg *goreality.Config, dialFn SpliceDialFunc) *SpliceHandler {
	if cfg == nil || cfg.SpliceSecret == "" || realityCfg == nil || realityCfg.PrivateKey == nil {
		return nil
	}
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
			names[k] = true
			names[strings.ToLower(k)] = true
		}
	}
	return &SpliceHandler{
		secret:      cfg.SpliceSecret,
		serverPriv:  realityCfg.PrivateKey,
		serverNames: names,
		maxSkew:     skew,
		dialFn:      dialFn,
		replay:      make(map[[32]byte]time.Time),
	}
}

func (h *SpliceHandler) seenReplay(eph [32]byte, now time.Time) bool {
	h.replayMu.Lock()
	defer h.replayMu.Unlock()
	if exp, ok := h.replay[eph]; ok && now.Before(exp) {
		return true
	}
	window := h.maxSkew * 2
	if len(h.replay) >= maxReplayEntries {
		for k, exp := range h.replay {
			if !now.Before(exp) {
				delete(h.replay, k)
			}
		}
		if len(h.replay) >= maxReplayEntries {
			for k := range h.replay {
				delete(h.replay, k)
				break
			}
		}
	}
	h.replay[eph] = now.Add(window)
	return false
}

// HandleOrPassThrough inspects the initial ClientHello. If authenticated as ECH-Splice,
// it handles the connection completely (returning handled=true). Otherwise it returns a
// prefixConn replaying the exact consumed bytes for standard REALITY handling.
func (h *SpliceHandler) HandleOrPassThrough(conn net.Conn) (net.Conn, bool, error) {
	if h == nil {
		return conn, false, nil
	}
	var captured bytes.Buffer
	rr := io.TeeReader(conn, &captured)

	_ = conn.SetReadDeadline(time.Now().Add(spliceReadTimeout))
	var hdr [5]byte
	if _, err := io.ReadFull(rr, hdr[:]); err != nil {
		_ = conn.SetReadDeadline(time.Time{})
		if captured.Len() == 0 {
			conn.Close()
			return nil, true, err
		}
		return &PrefixConn{Conn: conn, prefix: captured.Bytes()}, false, nil
	}
	if hdr[0] != tlsRecordHandshake || hdr[1] != 0x03 {
		_ = conn.SetReadDeadline(time.Time{})
		return &PrefixConn{Conn: conn, prefix: captured.Bytes()}, false, nil
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > maxTLSRecordLen {
		_ = conn.SetReadDeadline(time.Time{})
		return &PrefixConn{Conn: conn, prefix: captured.Bytes()}, false, nil
	}
	rec := make([]byte, 5+recLen)
	copy(rec[:5], hdr[:])
	if _, err := io.ReadFull(rr, rec[5:]); err != nil {
		_ = conn.SetReadDeadline(time.Time{})
		return &PrefixConn{Conn: conn, prefix: captured.Bytes()}, false, nil
	}
	_ = conn.SetReadDeadline(time.Time{})

	now := time.Now()
	origCH, target, err := UnmaskECHClientHello(rec, h.serverPriv, h.secret, h.serverNames, now, h.maxSkew, func(eph [32]byte) bool {
		return h.seenReplay(eph, now)
	})
	if err != nil {
		return &PrefixConn{Conn: conn, prefix: captured.Bytes()}, false, nil
	}

	dest, err := target.Destination()
	if err != nil {
		return &PrefixConn{Conn: conn, prefix: captured.Bytes()}, false, nil
	}

	h.serveSpliced(conn, origCH, dest)
	return nil, true, nil
}

func (h *SpliceHandler) serveSpliced(clientConn net.Conn, origCH []byte, dest net.Destination) {
	defer clientConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dialCtx, dialCancel := context.WithTimeout(ctx, spliceTargetTimeout)
	defer dialCancel()

	var targetStream io.ReadWriteCloser
	var err error
	if h.dialFn != nil {
		targetStream, err = h.dialFn(dialCtx, dest)
	} else {
		var d net.Dialer
		addr := dest.NetAddr()
		targetStream, err = d.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		xrayerrors.LogInfo(ctx, "REALITY ECH-Splice: dial ", dest, " failed: ", err)
		return
	}
	defer targetStream.Close()

	// Send restored ClientHello to real target.
	if _, err := writeAll(targetStream, origCH); err != nil {
		xrayerrors.LogInfo(ctx, "REALITY ECH-Splice: write ClientHello to ", dest, " failed: ", err)
		return
	}

	// Read target's first TLS record (must be TLS 1.3 ServerHello).
	shRec, err := readFirstTLSRecordWithTimeout(targetStream, spliceReadTimeout)
	if err != nil {
		xrayerrors.LogInfo(ctx, "REALITY ECH-Splice: read ServerHello from ", dest, " failed: ", err)
		MarkNonTLS13Target(dest)
		return
	}
	if !IsTLS13ServerHello(shRec) {
		MarkNonTLS13Target(dest)
		xrayerrors.LogInfo(ctx, "REALITY ECH-Splice: target ", dest, " is not TLS 1.3, aborting splice for REALITY fallback (enableXTLS=false)")
		return
	}

	xrayerrors.LogInfo(ctx, "REALITY ECH-Splice: spliced ", clientConn.RemoteAddr(), " -> ", dest, " (TLS 1.3 confirmed)")

	if _, err := writeAll(clientConn, shRec); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(targetStream, clientConn)
		closeWriteOrClose(targetStream)
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, targetStream)
		closeWriteOrClose(clientConn)
	}()
	wg.Wait()
}

func readFirstTLSRecordWithTimeout(r io.ReadCloser, timeout time.Duration) ([]byte, error) {
	timer := time.AfterFunc(timeout, func() {
		_ = r.Close()
	})
	defer timer.Stop()

	var hdr [5]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != tlsRecordHandshake && hdr[0] != 0x15 && hdr[0] != 0x14 {
		return nil, fmt.Errorf("unexpected TLS record type 0x%02x", hdr[0])
	}
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen <= 0 || recLen > maxTLSRecordLen {
		return nil, fmt.Errorf("invalid TLS record len %d", recLen)
	}
	rec := make([]byte, 5+recLen)
	copy(rec[:5], hdr[:])
	if _, err := io.ReadFull(r, rec[5:]); err != nil {
		return nil, err
	}
	return rec, nil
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

func closeWriteOrClose(rw any) {
	if cw, ok := rw.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
		return
	}
	if c, ok := rw.(io.Closer); ok {
		_ = c.Close()
	}
}

// PrefixConn replays captured ClientHello bytes before reading from the underlying net.Conn.
type PrefixConn struct {
	net.Conn
	mu     sync.Mutex
	prefix []byte
}

func (c *PrefixConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	if len(c.prefix) > 0 {
		n := copy(b, c.prefix)
		c.prefix = c.prefix[n:]
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()
	return c.Conn.Read(b)
}

// CloseWrite satisfies goreality.CloseWriteConn on pass-through fallback.
func (c *PrefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// RawConn returns the underlying net.Conn once buffered prefix bytes are drained.
func (c *PrefixConn) RawConn() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.prefix) > 0 {
		return nil
	}
	return c.Conn
}
