package reality

import (
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"math/big"
	stdnet "net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	echCapInPlaceReality byte = 0x01

	tlsCipherAES128GCM        uint16 = 0x1301
	tlsCipherAES256GCM        uint16 = 0x1302
	tlsCipherChaCha20Poly1305 uint16 = 0x1303

	tlsGroupX25519          uint16 = 0x001d
	tlsGroupX25519MLKEM768  uint16 = 0x11ec
	mlkem768CiphertextBytes        = 1088

	tlsExtALPN     uint16 = 0x0010
	tlsExtKeyShare uint16 = 0x0033

	tlsRecChangeCipherSpec byte = 0x14
	tlsRecAlert            byte = 0x15
	tlsRecHandshake        byte = 0x16
	tlsRecAppData          byte = 0x17

	tlsHSTypeServerHello         byte = 0x02
	tlsHSTypeEncryptedExtensions byte = 0x08
	tlsHSTypeCertificate         byte = 0x0b
	tlsHSTypeCertificateVerify   byte = 0x0f
	tlsHSTypeFinished            byte = 0x14

	tlsSigEd25519 uint16 = 0x0807

	tls13MaxPlaintext          = 16384
	maxConsecutiveEmptyRecords = 32
	maxInPlaceHSStream         = 65536
	maxTLS13Seq                = (uint64(1) << 48) - 1
	closeNotifyWriteTimeout    = 50 * time.Millisecond
	closeWriteFlushTimeout     = time.Second
)

var (
	// In-place REALITY Vision wrapper registered by package proxy at init time.
	inPlaceVisionWrapperMu sync.RWMutex
	inPlaceVisionWrapper   InPlaceVisionWrapperFunc

	inPlaceCertOnce  sync.Once
	inPlaceEdPriv    ed25519.PrivateKey
	inPlaceEdPub     ed25519.PublicKey
	inPlaceSignedDER []byte

	// RFC 8446 Section 4.1.3 legacy TLS 1.2 downgrade sentinels ("DOWNGRD\x01" / "DOWNGRD\x00").
	downgradeSentinelPrefix = []byte{0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44}

	// Precomputed TLS 1.3 early_secret -> derived1 constants per suite hash.
	tls13EmptyHashSHA256 [32]byte
	tls13Derived1SHA256  [32]byte
	tls13EmptyHashSHA384 [48]byte
	tls13Derived1SHA384  [48]byte

	errTLS13SeqOverflow = errors.New("tls13: sequence number limit reached")
)

func init() {
	h256 := sha256.Sum256(nil)
	tls13EmptyHashSHA256 = h256
	var z32 [32]byte
	es256, err := hkdf.Extract(sha256.New, z32[:], z32[:])
	if err != nil {
		panic(err)
	}
	d1_256, err := hkdfExpandLabel(sha256.New, es256, "derived", h256[:], 32)
	if err != nil {
		panic(err)
	}
	copy(tls13Derived1SHA256[:], d1_256)

	h384 := sha512.Sum384(nil)
	tls13EmptyHashSHA384 = h384
	var z48 [48]byte
	es384, err := hkdf.Extract(sha512.New384, z48[:], z48[:])
	if err != nil {
		panic(err)
	}
	d1_384, err := hkdfExpandLabel(sha512.New384, es384, "derived", h384[:], 48)
	if err != nil {
		panic(err)
	}
	copy(tls13Derived1SHA384[:], d1_384)
}

// InPlaceVisionWrapperFunc wraps a completed *InPlaceTLS13Conn in native Vision framing with XTLS disabled.
type InPlaceVisionWrapperFunc func(ctx context.Context, conn stdnet.Conn, userUUID []byte) (buf.Reader, buf.Writer)

// RegisterInPlaceVisionWrapper registers proxy's native Vision wrapper for ECH-Splice in-place fallback.
func RegisterInPlaceVisionWrapper(fn InPlaceVisionWrapperFunc) {
	inPlaceVisionWrapperMu.Lock()
	inPlaceVisionWrapper = fn
	inPlaceVisionWrapperMu.Unlock()
}

func getInPlaceVisionWrapper() InPlaceVisionWrapperFunc {
	inPlaceVisionWrapperMu.RLock()
	fn := inPlaceVisionWrapper
	inPlaceVisionWrapperMu.RUnlock()
	return fn
}

func initInPlaceRealityCert() {
	inPlaceCertOnce.Do(func() {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		pub := priv.Public().(ed25519.PublicKey)
		tmpl := x509.Certificate{SerialNumber: &big.Int{}}
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, pub, priv)
		if err != nil {
			panic(err)
		}
		parsed, err := x509.ParseCertificate(der)
		if err != nil || len(der) < 64 || !bytes.Equal(parsed.Signature, der[len(der)-64:]) {
			panic("unexpected Ed25519 X.509 DER signature layout")
		}
		inPlaceEdPriv = priv
		inPlaceEdPub = pub
		inPlaceSignedDER = der
	})
}

// NewPrefixConn wraps c so prefix is drained before reading from c.
func NewPrefixConn(c stdnet.Conn, prefix []byte) stdnet.Conn {
	if len(prefix) == 0 {
		return c
	}
	return &PrefixConn{
		Conn:   c,
		prefix: prefix,
	}
}

// ECHMaskSession holds per-connection ECH-Splice keying material needed for both direct splice
// and 0-RTT in-place REALITY TLS 1.3 + Vision upgrade.
type ECHMaskSession struct {
	MaskedCH   []byte
	EphPriv    *ecdh.PrivateKey
	SharedECH  []byte
	Salt       [32]byte
	PRK        [32]byte
	CHHash     [32]byte
	UpgradeTag [16]byte
	AuthKey    [32]byte
	VisionUUID [16]byte
}

// DeriveInPlaceUpgradeTag performs the minimal fast-path derivation needed on every TLS 1.3
// client handshake (PRK, CHHash, UpgradeTag), deferring AuthKey and VisionUUID unless upgrade occurs.
func DeriveInPlaceUpgradeTag(sharedECH, salt, chHS []byte) (prk [32]byte, chHash [32]byte, upgradeTag [16]byte, err error) {
	if len(sharedECH) != 32 || len(salt) != 32 || len(chHS) < 4 {
		return prk, chHash, upgradeTag, errors.New("invalid in-place ECH key material")
	}
	chHash = sha256.Sum256(chHS)
	extracted, err := hkdf.Extract(sha256.New, sharedECH, salt)
	if err != nil {
		return prk, chHash, upgradeTag, err
	}
	copy(prk[:], extracted)

	var infoBuf [72]byte
	tagInfo := append(infoBuf[:0], "xray-ech-in-place-reality-tag-v1"...)
	tagInfo = append(tagInfo, chHash[:]...)
	tagOut, err := hkdf.Expand(sha256.New, prk[:], string(tagInfo), 16)
	if err != nil {
		return prk, chHash, upgradeTag, err
	}
	copy(upgradeTag[:], tagOut)
	return prk, chHash, upgradeTag, nil
}

// DeriveInPlaceAuthAndVision derives REALITY authKey and Vision UUID from cached PRK and chHash.
func DeriveInPlaceAuthAndVision(prk, chHash [32]byte) (authKey [32]byte, visionUUID [16]byte, err error) {
	var infoBuf [72]byte
	authInfo := append(infoBuf[:0], "xray-ech-in-place-reality-auth-v1"...)
	authInfo = append(authInfo, chHash[:]...)
	authOut, err := hkdf.Expand(sha256.New, prk[:], string(authInfo), 32)
	if err != nil {
		return authKey, visionUUID, err
	}
	copy(authKey[:], authOut)

	uuidInfo := append(infoBuf[:0], "xray-ech-in-place-vision-uuid-v1"...)
	uuidInfo = append(uuidInfo, chHash[:]...)
	uuidOut, err := hkdf.Expand(sha256.New, prk[:], string(uuidInfo), 16)
	if err != nil {
		return authKey, visionUUID, err
	}
	copy(visionUUID[:], uuidOut)
	return authKey, visionUUID, nil
}

// DeriveInPlaceUpgradeMaterial derives upgradeTag, REALITY authKey, and Vision UUID from sharedECH,
// precomputed salt, and masked ClientHello handshake bytes (chHS = maskedCH[5:]).
func DeriveInPlaceUpgradeMaterial(sharedECH, salt, chHS []byte) (upgradeTag [16]byte, authKey [32]byte, visionUUID [16]byte, err error) {
	prk, chHash, upgradeTag, err := DeriveInPlaceUpgradeTag(sharedECH, salt, chHS)
	if err != nil {
		return upgradeTag, authKey, visionUUID, err
	}
	authKey, visionUUID, err = DeriveInPlaceAuthAndVision(prk, chHash)
	return upgradeTag, authKey, visionUUID, err
}

func deriveInPlaceOverrideSecretWithHash(sharedEB, sharedECH, salt []byte, chHash [32]byte, outLen int) ([]byte, error) {
	var ikm [64]byte
	copy(ikm[:32], sharedEB)
	copy(ikm[32:], sharedECH)
	prk, err := hkdf.Extract(sha256.New, ikm[:], salt)
	if err != nil {
		return nil, err
	}
	var infoBuf [72]byte
	info := append(infoBuf[:0], "xray-ech-in-place-reality-secret-v1"...)
	info = append(info, chHash[:]...)
	return hkdf.Expand(sha256.New, prk, string(info), outLen)
}

func deriveInPlaceOverrideSecret(sharedEB, sharedECH, salt, chHS []byte, outLen int) ([]byte, error) {
	return deriveInPlaceOverrideSecretWithHash(sharedEB, sharedECH, salt, sha256.Sum256(chHS), outLen)
}

// MatchInPlaceUpgradeTag returns true (and the ServerHello record length) iff shBytes begins
// with a complete TLS 1.3 ServerHello record whose Random[0:16] matches expectedTag.
func MatchInPlaceUpgradeTag(shBytes []byte, expectedTag [16]byte) (bool, int) {
	// Minimum valid TLS 1.3 ServerHello record: 5 (rec hdr) + 4 (hs hdr) + 2 (ver) + 32 (random) + 1 (sid=0) + 2 (cs) + 1 (comp) + 2 (extsLen) = 49.
	if len(shBytes) < 49 || shBytes[0] != tlsRecHandshake {
		return false, 0
	}
	recLen := int(binary.BigEndian.Uint16(shBytes[3:5]))
	total := 5 + recLen
	if recLen < 44 || total > len(shBytes) {
		return false, 0
	}
	hs := shBytes[5:total]
	if hs[0] != tlsHSTypeServerHello || hs[4] != 0x03 || hs[5] != 0x03 {
		return false, 0
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if 4+hsLen != len(hs) || len(hs) < 44 {
		return false, 0
	}
	if bytes.Equal(hs[6:38], hrrMagicRandom[:]) {
		return false, 0
	}
	if hmac.Equal(hs[6:22], expectedTag[:]) {
		return true, total
	}
	return false, 0
}

type tls13Suite struct {
	id        uint16
	hashFn    func() hash.Hash
	hashLen   int
	keyLen    int
	emptyHash []byte
	derived1  []byte
	newAEAD   func(key []byte) (cipher.AEAD, error)
}

func getTLS13Suite(id uint16) (tls13Suite, bool) {
	switch id {
	case tlsCipherAES128GCM:
		return tls13Suite{
			id:        tlsCipherAES128GCM,
			hashFn:    sha256.New,
			hashLen:   32,
			keyLen:    16,
			emptyHash: tls13EmptyHashSHA256[:],
			derived1:  tls13Derived1SHA256[:],
			newAEAD: func(key []byte) (cipher.AEAD, error) {
				b, err := aes.NewCipher(key)
				if err != nil {
					return nil, err
				}
				return cipher.NewGCM(b)
			},
		}, true
	case tlsCipherAES256GCM:
		return tls13Suite{
			id:        tlsCipherAES256GCM,
			hashFn:    sha512.New384,
			hashLen:   48,
			keyLen:    32,
			emptyHash: tls13EmptyHashSHA384[:],
			derived1:  tls13Derived1SHA384[:],
			newAEAD: func(key []byte) (cipher.AEAD, error) {
				b, err := aes.NewCipher(key)
				if err != nil {
					return nil, err
				}
				return cipher.NewGCM(b)
			},
		}, true
	case tlsCipherChaCha20Poly1305:
		return tls13Suite{
			id:        tlsCipherChaCha20Poly1305,
			hashFn:    sha256.New,
			hashLen:   32,
			keyLen:    32,
			emptyHash: tls13EmptyHashSHA256[:],
			derived1:  tls13Derived1SHA256[:],
			newAEAD:   chacha20poly1305.New,
		}, true
	default:
		return tls13Suite{}, false
	}
}

func hkdfExpandLabel(hashFn func() hash.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	fullLabelLen := 6 + len(label)
	var infoBuf [128]byte
	info := infoBuf[:0]
	info = binary.BigEndian.AppendUint16(info, uint16(length))
	info = append(info, byte(fullLabelLen))
	info = append(info, "tls13 "...)
	info = append(info, label...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdf.Expand(hashFn, secret, string(info), length)
}

type tls13TrafficState struct {
	aead cipher.AEAD
	iv   [12]byte
	seq  uint64
}

func newTLS13TrafficState(suite tls13Suite, trafficSecret []byte) (tls13TrafficState, error) {
	var st tls13TrafficState
	key, err := hkdfExpandLabel(suite.hashFn, trafficSecret, "key", nil, suite.keyLen)
	if err != nil {
		return st, err
	}
	iv, err := hkdfExpandLabel(suite.hashFn, trafficSecret, "iv", nil, 12)
	if err != nil {
		return st, err
	}
	aead, err := suite.newAEAD(key)
	if err != nil {
		return st, err
	}
	st.aead = aead
	copy(st.iv[:], iv)
	return st, nil
}

func (st *tls13TrafficState) fillNonce(dst *[12]byte, seq uint64) {
	*dst = st.iv
	var seqBuf [8]byte
	binary.BigEndian.PutUint64(seqBuf[:], seq)
	for i := 0; i < 8; i++ {
		dst[4+i] ^= seqBuf[i]
	}
}

func (st *tls13TrafficState) sealRecordInto(dst []byte, innerType byte, payload []byte, padLen int) ([]byte, error) {
	plainLen := len(payload) + 1 + padLen
	if plainLen > tls13MaxPlaintext+1 || len(payload) > tls13MaxPlaintext {
		return nil, errors.New("tls13: plaintext too large")
	}
	if st.seq >= maxTLS13Seq {
		return nil, errTLS13SeqOverflow
	}
	ctLen := plainLen + st.aead.Overhead()
	need := 5 + ctLen
	start := len(dst)
	if cap(dst)-start < need {
		grown := make([]byte, start+need, start+need+256)
		copy(grown, dst)
		dst = grown
	} else {
		dst = dst[:start+need]
	}
	rec := dst[start : start+need]
	rec[0] = tlsRecAppData
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(ctLen))
	copy(rec[5:], payload)
	rec[5+len(payload)] = innerType
	if padLen > 0 {
		clear(rec[5+len(payload)+1 : 5+plainLen])
	}

	var nonce [12]byte
	st.fillNonce(&nonce, st.seq)
	st.seq++
	st.aead.Seal(rec[5:5], nonce[:], rec[5:5+plainLen], rec[:5])
	return dst, nil
}

// sealRecordInPlace seals a TLS 1.3 record whose header placeholder (5B) + plaintext + innerType
// have already been appended starting at recStart in *dst, growing only for the AEAD overhead.
func (st *tls13TrafficState) sealRecordInPlace(dst *[]byte, recStart, plainLen int) error {
	if plainLen < 1 || plainLen > tls13MaxPlaintext+1 {
		return errors.New("tls13: plaintext length out of range")
	}
	if st.seq >= maxTLS13Seq {
		return errTLS13SeqOverflow
	}
	ov := st.aead.Overhead()
	ctLen := plainLen + ov
	needTotal := recStart + 5 + ctLen
	bufSlice := *dst
	if cap(bufSlice) < needTotal {
		grown := make([]byte, needTotal, needTotal+256)
		copy(grown, bufSlice[:recStart+5+plainLen])
		bufSlice = grown
	} else {
		bufSlice = bufSlice[:needTotal]
	}
	rec := bufSlice[recStart:needTotal]
	rec[0] = tlsRecAppData
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(ctLen))

	var nonce [12]byte
	st.fillNonce(&nonce, st.seq)
	st.seq++
	st.aead.Seal(rec[5:5], nonce[:], rec[5:5+plainLen], rec[:5])
	*dst = bufSlice
	return nil
}

func (st *tls13TrafficState) openRecord(recHeader, ciphertext []byte) (byte, []byte, error) {
	if st.seq >= maxTLS13Seq {
		return 0, nil, errTLS13SeqOverflow
	}
	var nonce [12]byte
	st.fillNonce(&nonce, st.seq)
	pt, err := st.aead.Open(ciphertext[:0], nonce[:], ciphertext, recHeader)
	if err != nil {
		return 0, nil, err
	}
	st.seq++
	if len(pt) > tls13MaxPlaintext+1 {
		return 0, nil, errors.New("tls13: decrypted inner plaintext too large")
	}
	i := len(pt) - 1
	for i >= 0 && pt[i] == 0 {
		i--
	}
	if i < 0 {
		return 0, nil, errors.New("tls13: missing inner content type")
	}
	content := pt[:i]
	if len(content) > tls13MaxPlaintext {
		return 0, nil, errors.New("tls13: inner fragment too large")
	}
	return pt[i], content, nil
}

type tls13HandshakeSchedule struct {
	suite          tls13Suite
	clientHS       []byte
	serverHS       []byte
	masterSecret   []byte
	clientFinished []byte
	serverFinished []byte
}

func computeTLS13HandshakeSchedule(suite tls13Suite, overrideSecret, transcriptSH []byte) (*tls13HandshakeSchedule, error) {
	hsSecret, err := hkdf.Extract(suite.hashFn, overrideSecret, suite.derived1)
	if err != nil {
		return nil, err
	}
	clientHS, err := hkdfExpandLabel(suite.hashFn, hsSecret, "c hs traffic", transcriptSH, suite.hashLen)
	if err != nil {
		return nil, err
	}
	serverHS, err := hkdfExpandLabel(suite.hashFn, hsSecret, "s hs traffic", transcriptSH, suite.hashLen)
	if err != nil {
		return nil, err
	}
	derived2, err := hkdfExpandLabel(suite.hashFn, hsSecret, "derived", suite.emptyHash, suite.hashLen)
	if err != nil {
		return nil, err
	}
	var zeros [48]byte
	masterSecret, err := hkdf.Extract(suite.hashFn, zeros[:suite.hashLen], derived2)
	if err != nil {
		return nil, err
	}
	clientFinKey, err := hkdfExpandLabel(suite.hashFn, clientHS, "finished", nil, suite.hashLen)
	if err != nil {
		return nil, err
	}
	serverFinKey, err := hkdfExpandLabel(suite.hashFn, serverHS, "finished", nil, suite.hashLen)
	if err != nil {
		return nil, err
	}
	return &tls13HandshakeSchedule{
		suite:          suite,
		clientHS:       clientHS,
		serverHS:       serverHS,
		masterSecret:   masterSecret,
		clientFinished: clientFinKey,
		serverFinished: serverFinKey,
	}, nil
}

func deriveTLS13AppSecrets(suite tls13Suite, masterSecret, transcriptSF []byte) (clientApp, serverApp []byte, err error) {
	clientApp, err = hkdfExpandLabel(suite.hashFn, masterSecret, "c ap traffic", transcriptSF, suite.hashLen)
	if err != nil {
		return nil, nil, err
	}
	serverApp, err = hkdfExpandLabel(suite.hashFn, masterSecret, "s ap traffic", transcriptSF, suite.hashLen)
	if err != nil {
		return nil, nil, err
	}
	return clientApp, serverApp, nil
}

type tls13Schedule struct {
	suite          tls13Suite
	clientHS       []byte
	serverHS       []byte
	clientApp      []byte
	serverApp      []byte
	clientFinished []byte
	serverFinished []byte
}

func computeTLS13Schedule(suite tls13Suite, overrideSecret, transcriptSH, transcriptSF []byte) (*tls13Schedule, error) {
	hs, err := computeTLS13HandshakeSchedule(suite, overrideSecret, transcriptSH)
	if err != nil {
		return nil, err
	}
	clientApp, serverApp, err := deriveTLS13AppSecrets(suite, hs.masterSecret, transcriptSF)
	if err != nil {
		return nil, err
	}
	return &tls13Schedule{
		suite:          suite,
		clientHS:       hs.clientHS,
		serverHS:       hs.serverHS,
		clientApp:      clientApp,
		serverApp:      serverApp,
		clientFinished: hs.clientFinished,
		serverFinished: hs.serverFinished,
	}, nil
}

func computeFinishedHMAC(hashFn func() hash.Hash, finKey, transcript []byte) []byte {
	mac := hmac.New(hashFn, finKey)
	mac.Write(transcript)
	return mac.Sum(nil)
}

func buildCertVerifyInput(dst *[162]byte, transcriptCert []byte) []byte {
	for i := 0; i < 64; i++ {
		dst[i] = 0x20
	}
	const ctxStr = "TLS 1.3, server CertificateVerify\x00"
	copy(dst[64:], ctxStr)
	copy(dst[64+len(ctxStr):], transcriptCert)
	return dst[:64+len(ctxStr)+len(transcriptCert)]
}

func pickInPlaceParams(cipherSuites []byte, keyShareGroups []uint16) (uint16, uint16, bool) {
	var chosenSuite uint16
	for i := 0; i+1 < len(cipherSuites); i += 2 {
		id := binary.BigEndian.Uint16(cipherSuites[i : i+2])
		if id == tlsCipherAES128GCM || id == tlsCipherAES256GCM || id == tlsCipherChaCha20Poly1305 {
			chosenSuite = id
			break
		}
	}
	if chosenSuite == 0 {
		return 0, 0, false
	}
	// Respect client's preferred key_share order (e.g. X25519MLKEM768 first in modern browsers).
	for _, g := range keyShareGroups {
		if g == tlsGroupX25519MLKEM768 || g == tlsGroupX25519 {
			return chosenSuite, g, true
		}
	}
	return 0, 0, false
}

func clientOffersCompatibleInPlaceParams(ch *parsedClientHello) bool {
	if ch == nil {
		return false
	}
	var ksBuf [8]uint16
	groups := parseClientKeyShareGroups(ch.keyShareData, ksBuf[:0])
	_, _, ok := pickInPlaceParams(ch.cipherSuites, groups)
	return ok
}

func buildInPlaceServerHello(upgradeTag [16]byte, sessionID []byte, cipherSuite, keyShareGroup uint16, serverX25519Pub []byte) ([]byte, error) {
	var random [32]byte
	copy(random[:16], upgradeTag[:])
	for {
		if _, err := rand.Read(random[16:]); err != nil {
			return nil, err
		}
		if !bytes.Equal(random[24:31], downgradeSentinelPrefix) && !bytes.Equal(random[:], hrrMagicRandom[:]) {
			break
		}
	}

	var keySharePayload []byte
	if keyShareGroup == tlsGroupX25519MLKEM768 {
		keySharePayload = make([]byte, mlkem768CiphertextBytes+32)
		if _, err := rand.Read(keySharePayload[:mlkem768CiphertextBytes]); err != nil {
			return nil, err
		}
		copy(keySharePayload[mlkem768CiphertextBytes:], serverX25519Pub)
	} else {
		keySharePayload = serverX25519Pub
	}

	ksExtLen := 2 + 2 + len(keySharePayload)
	extsLen := (4 + 2) + (4 + ksExtLen)
	bodyLen := 2 + 32 + 1 + len(sessionID) + 2 + 1 + 2 + extsLen
	hs := make([]byte, 4+bodyLen)
	hs[0] = tlsHSTypeServerHello
	hs[1] = byte(bodyLen >> 16)
	hs[2] = byte(bodyLen >> 8)
	hs[3] = byte(bodyLen)

	p := 4
	hs[p], hs[p+1] = 0x03, 0x03 // legacy_version TLS 1.2
	p += 2
	copy(hs[p:p+32], random[:])
	p += 32
	hs[p] = byte(len(sessionID))
	p++
	copy(hs[p:], sessionID)
	p += len(sessionID)
	binary.BigEndian.PutUint16(hs[p:p+2], cipherSuite)
	p += 2
	hs[p] = 0x00 // compression_method null
	p++
	binary.BigEndian.PutUint16(hs[p:p+2], uint16(extsLen))
	p += 2
	binary.BigEndian.PutUint16(hs[p:p+2], extSupportedVersions)
	binary.BigEndian.PutUint16(hs[p+2:p+4], 2)
	binary.BigEndian.PutUint16(hs[p+4:p+6], 0x0304)
	p += 6
	binary.BigEndian.PutUint16(hs[p:p+2], tlsExtKeyShare)
	binary.BigEndian.PutUint16(hs[p+2:p+4], uint16(ksExtLen))
	binary.BigEndian.PutUint16(hs[p+4:p+6], keyShareGroup)
	binary.BigEndian.PutUint16(hs[p+6:p+8], uint16(len(keySharePayload)))
	copy(hs[p+8:], keySharePayload)
	return hs, nil
}

func buildInPlaceEncryptedExtensionsFromRaw(alpnData []byte) []byte {
	chosen := pickClientALPNBytes(alpnData)
	var exts []byte
	if len(chosen) > 0 {
		protoLen := 1 + len(chosen)
		exts = make([]byte, 4+2+protoLen)
		binary.BigEndian.PutUint16(exts[0:2], tlsExtALPN)
		binary.BigEndian.PutUint16(exts[2:4], uint16(2+protoLen))
		binary.BigEndian.PutUint16(exts[4:6], uint16(protoLen))
		exts[6] = byte(len(chosen))
		copy(exts[7:], chosen)
	}
	bodyLen := 2 + len(exts)
	hs := make([]byte, 4+bodyLen)
	hs[0] = tlsHSTypeEncryptedExtensions
	hs[1] = byte(bodyLen >> 16)
	hs[2] = byte(bodyLen >> 8)
	hs[3] = byte(bodyLen)
	binary.BigEndian.PutUint16(hs[4:6], uint16(len(exts)))
	copy(hs[6:], exts)
	return hs
}

func buildInPlaceCertificateMsg(authKey [32]byte) []byte {
	initInPlaceRealityCert()
	certLen := len(inPlaceSignedDER)
	entryLen := 3 + certLen + 2
	listLen := entryLen
	bodyLen := 1 + 3 + listLen
	hs := make([]byte, 4+bodyLen)
	hs[0] = tlsHSTypeCertificate
	hs[1] = byte(bodyLen >> 16)
	hs[2] = byte(bodyLen >> 8)
	hs[3] = byte(bodyLen)
	hs[4] = 0 // certificate_request_context len
	hs[5] = byte(listLen >> 16)
	hs[6] = byte(listLen >> 8)
	hs[7] = byte(listLen)
	hs[8] = byte(certLen >> 16)
	hs[9] = byte(certLen >> 8)
	hs[10] = byte(certLen)
	copy(hs[11:], inPlaceSignedDER)
	mac := hmac.New(sha512.New, authKey[:])
	mac.Write(inPlaceEdPub)
	sig := mac.Sum(nil)
	copy(hs[11+certLen-64:11+certLen], sig)
	return hs
}

func buildInPlaceCertificateVerifyMsg(transcriptCert []byte) ([]byte, error) {
	var msgBuf [162]byte
	sig, err := inPlaceEdPriv.Sign(rand.Reader, buildCertVerifyInput(&msgBuf, transcriptCert), crypto.Hash(0))
	if err != nil {
		return nil, err
	}
	bodyLen := 2 + 2 + len(sig)
	hs := make([]byte, 4+bodyLen)
	hs[0] = tlsHSTypeCertificateVerify
	hs[1] = byte(bodyLen >> 16)
	hs[2] = byte(bodyLen >> 8)
	hs[3] = byte(bodyLen)
	binary.BigEndian.PutUint16(hs[4:6], tlsSigEd25519)
	binary.BigEndian.PutUint16(hs[6:8], uint16(len(sig)))
	copy(hs[8:], sig)
	return hs, nil
}

func buildInPlaceFinishedMsg(finKey, transcript []byte, hashFn func() hash.Hash) []byte {
	vd := computeFinishedHMAC(hashFn, finKey, transcript)
	hs := make([]byte, 4+len(vd))
	hs[0] = tlsHSTypeFinished
	hs[1] = byte(len(vd) >> 16)
	hs[2] = byte(len(vd) >> 8)
	hs[3] = byte(len(vd))
	copy(hs[4:], vd)
	return hs
}

func appendPlaintextTLSRecord(dst []byte, recType byte, payload []byte) []byte {
	start := len(dst)
	dst = append(dst, make([]byte, 5+len(payload))...)
	dst[start] = recType
	dst[start+1] = 0x03
	dst[start+2] = 0x03
	binary.BigEndian.PutUint16(dst[start+3:start+5], uint16(len(payload)))
	copy(dst[start+5:], payload)
	return dst
}

// InPlaceTLS13Conn implements a RFC 8446 TLS 1.3 encrypted net.Conn after in-place REALITY upgrade.
type InPlaceTLS13Conn struct {
	raw        stdnet.Conn
	cipher     uint16
	readState  tls13TrafficState
	writeState tls13TrafficState

	// Handshake completion fields stored only until server finishes ReadClientFinished.
	expectClientHS    *tls13TrafficState
	expectedClientFin []byte
	clientFinTimeout  time.Duration
	hasSessionID      bool

	hasPendingFlight atomic.Bool
	pendingFlight    []byte

	deadlineMu        sync.Mutex
	userReadDeadline  time.Time
	userWriteDeadline time.Time
	interrupted       atomic.Bool
	closed            atomic.Bool

	readMu       sync.Mutex
	rawBuf       []byte
	rawStart     int
	rawEnd       int
	readErr      error
	appBuf       []byte
	appOff       int
	peerClosed   bool
	sawClientCCS bool

	writeMu     sync.Mutex
	writeBuf    []byte
	writeErr    error
	writeClosed bool
	closeOnce   sync.Once
	notifyOnce  sync.Once
}

func isTimeoutNetErr(err error) bool {
	if err == nil {
		return false
	}
	var ne stdnet.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *InPlaceTLS13Conn) ensureRawBuf(minSize int) {
	if len(c.rawBuf) >= minSize {
		return
	}
	size := 32768
	if minSize > size {
		size = minSize
	}
	nb := make([]byte, size)
	if c.rawEnd > c.rawStart {
		copy(nb, c.rawBuf[c.rawStart:c.rawEnd])
		c.rawEnd -= c.rawStart
		c.rawStart = 0
	} else {
		c.rawStart = 0
		c.rawEnd = 0
	}
	c.rawBuf = nb
}

func (c *InPlaceTLS13Conn) trySliceRawRecord() (recType byte, hdr [5]byte, body []byte, ok bool, err error) {
	avail := c.rawEnd - c.rawStart
	if avail < 5 {
		return 0, hdr, nil, false, nil
	}
	copy(hdr[:], c.rawBuf[c.rawStart:c.rawStart+5])
	recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
	if recLen > tls13MaxPlaintext+256 {
		return 0, hdr, nil, false, errors.New("tls13: record too large")
	}
	if avail < 5+recLen {
		return 0, hdr, nil, false, nil
	}
	body = c.rawBuf[c.rawStart+5 : c.rawStart+5+recLen]
	c.rawStart += 5 + recLen
	if c.rawStart == c.rawEnd {
		c.rawStart = 0
		c.rawEnd = 0
	}
	return hdr[0], hdr, body, true, nil
}

func (c *InPlaceTLS13Conn) readRawRecord() (byte, [5]byte, []byte, error) {
	var hdr [5]byte
	if c.readErr != nil {
		return 0, hdr, nil, c.readErr
	}
	c.ensureRawBuf(32768)

	emptyReads := 0
	for {
		recType, h, body, ok, perr := c.trySliceRawRecord()
		if perr != nil {
			c.readErr = perr
			return 0, h, nil, perr
		}
		if ok {
			return recType, h, body, nil
		}

		need := 5
		if c.rawEnd-c.rawStart >= 5 {
			need = 5 + int(binary.BigEndian.Uint16(c.rawBuf[c.rawStart+3:c.rawStart+5]))
			if need > len(c.rawBuf) {
				c.ensureRawBuf(need)
			}
		}
		if c.rawStart > 0 && len(c.rawBuf)-c.rawStart < need {
			copy(c.rawBuf, c.rawBuf[c.rawStart:c.rawEnd])
			c.rawEnd -= c.rawStart
			c.rawStart = 0
		} else if c.rawStart == c.rawEnd {
			c.rawStart = 0
			c.rawEnd = 0
		}

		n, rerr := c.raw.Read(c.rawBuf[c.rawEnd:])
		if n > 0 {
			c.rawEnd += n
			emptyReads = 0
		} else if rerr == nil {
			emptyReads++
			if emptyReads >= 100 {
				c.readErr = io.ErrNoProgress
				return 0, h, nil, io.ErrNoProgress
			}
		}
		if rerr != nil {
			recType, h, body, ok, perr := c.trySliceRawRecord()
			if perr != nil {
				c.readErr = perr
				return 0, h, nil, perr
			}
			if ok {
				return recType, h, body, nil
			}
			if isTimeoutNetErr(rerr) {
				// Preserve partial bytes in c.rawBuf for clean resumption on next Read().
				return 0, h, nil, rerr
			}
			if errors.Is(rerr, io.EOF) && c.rawEnd > c.rawStart {
				rerr = io.ErrUnexpectedEOF
			}
			c.readErr = rerr
			return 0, h, nil, rerr
		}
	}
}

func (c *InPlaceTLS13Conn) flushPendingFlight() error {
	if !c.hasPendingFlight.Load() {
		return nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.writeErr != nil {
		return c.writeErr
	}
	if len(c.pendingFlight) == 0 {
		c.hasPendingFlight.Store(false)
		return nil
	}
	c.deadlineMu.Lock()
	dl := time.Now().Add(probeServerHelloTimeout)
	if !c.userWriteDeadline.IsZero() && c.userWriteDeadline.Before(dl) {
		dl = c.userWriteDeadline
	}
	_ = c.raw.SetWriteDeadline(dl)
	c.deadlineMu.Unlock()
	_, wErr := writeAll(c.raw, c.pendingFlight)
	c.deadlineMu.Lock()
	_ = c.raw.SetWriteDeadline(c.userWriteDeadline)
	c.deadlineMu.Unlock()
	c.pendingFlight = nil
	if wErr != nil {
		c.writeErr = wErr
		return wErr
	}
	c.hasPendingFlight.Store(false)
	return nil
}

// ReadClientFinished waits for and authenticates the client's CCS + Finished flight.
// Must be called by the server before decrypting application data.
func (c *InPlaceTLS13Conn) ReadClientFinished(timeout time.Duration) error {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return c.readClientFinishedLocked(timeout)
}

func (c *InPlaceTLS13Conn) readClientFinishedLocked(timeout time.Duration) error {
	if c.expectClientHS == nil {
		return nil
	}
	if err := c.flushPendingFlight(); err != nil {
		c.readErr = err
		return err
	}
	if c.readErr != nil {
		return c.readErr
	}

	c.deadlineMu.Lock()
	if !c.interrupted.Load() && timeout > 0 {
		dl := time.Now().Add(timeout)
		if !c.userReadDeadline.IsZero() && c.userReadDeadline.Before(dl) {
			dl = c.userReadDeadline
		}
		_ = c.raw.SetReadDeadline(dl)
	}
	c.deadlineMu.Unlock()

	defer func() {
		c.deadlineMu.Lock()
		if !c.interrupted.Load() {
			_ = c.raw.SetReadDeadline(c.userReadDeadline)
		}
		c.deadlineMu.Unlock()
	}()

	for {
		recType, hdr, body, err := c.readRawRecord()
		if err != nil {
			if errors.Is(err, io.EOF) {
				c.readErr = io.ErrUnexpectedEOF
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if recType == tlsRecChangeCipherSpec {
			if c.sawClientCCS || len(body) != 1 || body[0] != 0x01 {
				c.readErr = errors.New("tls13: invalid or duplicate CCS from client")
				return c.readErr
			}
			c.sawClientCCS = true
			continue
		}
		if recType != tlsRecAppData {
			c.readErr = fmt.Errorf("tls13: unexpected record type 0x%02x awaiting client Finished", recType)
			return c.readErr
		}
		innerType, pt, err := c.expectClientHS.openRecord(hdr[:], body)
		if err != nil {
			c.readErr = fmt.Errorf("tls13: client Finished decrypt failed: %w", err)
			return c.readErr
		}
		if innerType != tlsRecHandshake {
			c.readErr = fmt.Errorf("tls13: expected handshake inner type for Finished, got 0x%02x", innerType)
			return c.readErr
		}
		if len(pt) < 4 || pt[0] != tlsHSTypeFinished {
			c.readErr = errors.New("tls13: expected Finished handshake message")
			return c.readErr
		}
		hsLen := int(pt[1])<<16 | int(pt[2])<<8 | int(pt[3])
		if 4+hsLen != len(pt) || !hmac.Equal(pt[4:], c.expectedClientFin) {
			c.readErr = errors.New("tls13: invalid client Finished verify_data")
			return c.readErr
		}
		c.expectClientHS = nil
		c.expectedClientFin = nil
		return nil
	}
}

func (c *InPlaceTLS13Conn) readNextAppPlaintextLocked() ([]byte, error) {
	if c.peerClosed {
		return nil, io.EOF
	}
	if c.readErr != nil {
		return nil, c.readErr
	}
	emptyCount := 0
	for {
		recType, hdr, body, err := c.readRawRecord()
		if err != nil {
			return nil, err
		}
		// RFC 8446 §5: no unauthenticated CCS or plaintext Alert allowed after handshake.
		if recType != tlsRecAppData {
			c.readErr = fmt.Errorf("tls13: unexpected post-handshake record type 0x%02x", recType)
			return nil, c.readErr
		}
		innerType, pt, err := c.readState.openRecord(hdr[:], body)
		if err != nil {
			c.readErr = err
			return nil, err
		}
		switch innerType {
		case tlsRecAppData:
			if len(pt) == 0 {
				emptyCount++
				if emptyCount > maxConsecutiveEmptyRecords {
					c.readErr = errors.New("tls13: too many consecutive empty records")
					return nil, c.readErr
				}
				continue
			}
			return pt, nil
		case tlsRecAlert:
			if len(pt) != 2 {
				c.readErr = errors.New("tls13: invalid alert record length")
				return nil, c.readErr
			}
			if pt[1] == 0 {
				c.peerClosed = true
				return nil, io.EOF
			}
			c.readErr = fmt.Errorf("tls13: peer sent fatal alert level=%d desc=%d", pt[0], pt[1])
			return nil, c.readErr
		case tlsRecHandshake:
			if len(pt) == 0 {
				c.readErr = errors.New("tls13: empty post-handshake message")
				return nil, c.readErr
			}
			emptyCount++
			if emptyCount > maxConsecutiveEmptyRecords {
				c.readErr = errors.New("tls13: too many post-handshake messages")
				return nil, c.readErr
			}
			continue
		default:
			c.readErr = fmt.Errorf("tls13: unknown inner type 0x%02x", innerType)
			return nil, c.readErr
		}
	}
}

func (c *InPlaceTLS13Conn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.expectClientHS != nil {
		if err := c.readClientFinishedLocked(c.clientFinTimeout); err != nil {
			return 0, err
		}
	}
	if c.appOff < len(c.appBuf) {
		n := copy(p, c.appBuf[c.appOff:])
		c.appOff += n
		if c.appOff >= len(c.appBuf) {
			c.appBuf = nil
			c.appOff = 0
		}
		return n, nil
	}
	pt, err := c.readNextAppPlaintextLocked()
	if err != nil {
		return 0, err
	}
	n := copy(p, pt)
	if n < len(pt) {
		// Safe zero-copy alias into c.rawBuf because appBuf is always drained before next readRawRecord().
		c.appBuf = pt[n:]
		c.appOff = 0
	}
	return n, nil
}

// ReadMultiBuffer implements buf.Reader so Xray reads directly into pooled 8KB buffers under 1 lock.
func (c *InPlaceTLS13Conn) ReadMultiBuffer() (buf.MultiBuffer, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.expectClientHS != nil {
		if err := c.readClientFinishedLocked(c.clientFinTimeout); err != nil {
			return nil, err
		}
	}
	if c.appOff < len(c.appBuf) {
		rem := c.appBuf[c.appOff:]
		c.appBuf = nil
		c.appOff = 0
		return sliceToMultiBuffer(rem), nil
	}
	pt, err := c.readNextAppPlaintextLocked()
	if err != nil {
		return nil, err
	}
	return sliceToMultiBuffer(pt), nil
}

func (c *InPlaceTLS13Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeClosed || c.closed.Load() {
		return 0, stdnet.ErrClosed
	}
	if c.writeErr != nil {
		return 0, c.writeErr
	}

	out := c.writeBuf[:0]
	hadPending := false
	if len(c.pendingFlight) > 0 {
		out = append(out, c.pendingFlight...)
		c.pendingFlight = nil
		hadPending = true
	}

	total := 0
	flushed := 0
	for total < len(p) {
		end := total + tls13MaxPlaintext
		if end > len(p) {
			end = len(p)
		}
		var err error
		out, err = c.writeState.sealRecordInto(out, tlsRecAppData, p[total:end], 0)
		if err != nil {
			c.writeBuf = out[:0]
			c.writeErr = err
			return flushed, err
		}
		total = end
		if len(out) >= 32768 || total == len(p) {
			if _, werr := writeAll(c.raw, out); werr != nil {
				c.writeBuf = out[:0]
				c.writeErr = werr
				return flushed, werr
			}
			flushed = total
			if hadPending {
				c.hasPendingFlight.Store(false)
				hadPending = false
			}
			out = out[:0]
		}
	}
	c.writeBuf = out[:0]
	return flushed, nil
}

// WriteMultiBuffer implements buf.Writer so Xray coalesces multiple buffers into minimal TLS records and syscalls.
func (c *InPlaceTLS13Conn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	if mb.IsEmpty() {
		return nil
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeClosed || c.closed.Load() {
		return stdnet.ErrClosed
	}
	if c.writeErr != nil {
		return c.writeErr
	}

	out := c.writeBuf[:0]
	hadPending := false
	if len(c.pendingFlight) > 0 {
		out = append(out, c.pendingFlight...)
		c.pendingFlight = nil
		hadPending = true
	}

	recStart := -1
	curPlain := 0
	flushRecord := func() error {
		if recStart < 0 {
			return nil
		}
		out = append(out, tlsRecAppData)
		curPlain++
		if err := c.writeState.sealRecordInPlace(&out, recStart, curPlain); err != nil {
			return err
		}
		recStart = -1
		curPlain = 0
		return nil
	}

	for _, b := range mb {
		if b == nil || b.IsEmpty() {
			continue
		}
		data := b.Bytes()
		for len(data) > 0 {
			if recStart < 0 {
				recStart = len(out)
				out = append(out, 0, 0, 0, 0, 0)
			}
			take := tls13MaxPlaintext - curPlain
			if take > len(data) {
				take = len(data)
			}
			out = append(out, data[:take]...)
			curPlain += take
			data = data[take:]
			if curPlain == tls13MaxPlaintext {
				if err := flushRecord(); err != nil {
					c.writeBuf = out[:0]
					c.writeErr = err
					return err
				}
				if len(out) >= 32768 {
					if _, werr := writeAll(c.raw, out); werr != nil {
						c.writeBuf = out[:0]
						c.writeErr = werr
						return werr
					}
					if hadPending {
						c.hasPendingFlight.Store(false)
						hadPending = false
					}
					out = out[:0]
				}
			}
		}
	}
	if err := flushRecord(); err != nil {
		c.writeBuf = out[:0]
		c.writeErr = err
		return err
	}
	if len(out) > 0 {
		if _, werr := writeAll(c.raw, out); werr != nil {
			c.writeBuf = out[:0]
			c.writeErr = werr
			return werr
		}
		if hadPending {
			c.hasPendingFlight.Store(false)
			hadPending = false
		}
	} else if hadPending {
		c.hasPendingFlight.Store(false)
	}
	c.writeBuf = out[:0]
	return nil
}

func (c *InPlaceTLS13Conn) writeCloseNotifyLocked(deadline time.Duration) {
	c.notifyOnce.Do(func() {
		if c.writeClosed || c.writeErr != nil {
			return
		}
		out := c.writeBuf[:0]
		hadPending := false
		if len(c.pendingFlight) > 0 {
			out = append(out, c.pendingFlight...)
			c.pendingFlight = nil
			hadPending = true
		}
		var err error
		out, err = c.writeState.sealRecordInto(out, tlsRecAlert, []byte{1, 0}, 0)
		if err == nil {
			c.deadlineMu.Lock()
			_ = c.raw.SetWriteDeadline(time.Now().Add(deadline))
			c.deadlineMu.Unlock()
			_, wErr := writeAll(c.raw, out)
			c.deadlineMu.Lock()
			_ = c.raw.SetWriteDeadline(c.userWriteDeadline)
			c.deadlineMu.Unlock()
			if wErr != nil {
				c.writeErr = wErr
			} else if hadPending {
				c.hasPendingFlight.Store(false)
			}
		} else {
			c.writeErr = err
		}
		c.writeBuf = out[:0]
		c.writeClosed = true
	})
}

func (c *InPlaceTLS13Conn) CloseWrite() error {
	c.writeMu.Lock()
	if c.closed.Load() {
		c.writeMu.Unlock()
		return stdnet.ErrClosed
	}
	c.writeCloseNotifyLocked(closeWriteFlushTimeout)
	c.writeMu.Unlock()
	if err, ok := closeWriteViaUnwrap(c.raw); ok {
		return err
	}
	return nil
}

func (c *InPlaceTLS13Conn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.deadlineMu.Lock()
		c.interrupted.Store(true)
		c.deadlineMu.Unlock()
		if c.writeMu.TryLock() {
			c.writeCloseNotifyLocked(closeNotifyWriteTimeout)
			c.writeMu.Unlock()
		}
		err = c.raw.Close()
	})
	return err
}

func (c *InPlaceTLS13Conn) Interrupt() {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.interrupted.Store(true)
	_ = c.raw.SetReadDeadline(time.Unix(1, 0))
}

func (c *InPlaceTLS13Conn) LocalAddr() stdnet.Addr  { return c.raw.LocalAddr() }
func (c *InPlaceTLS13Conn) RemoteAddr() stdnet.Addr { return c.raw.RemoteAddr() }

func (c *InPlaceTLS13Conn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.userReadDeadline = t
	c.userWriteDeadline = t
	if c.interrupted.Load() {
		return c.raw.SetWriteDeadline(t)
	}
	return c.raw.SetDeadline(t)
}

func (c *InPlaceTLS13Conn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.userReadDeadline = t
	if c.interrupted.Load() {
		return nil
	}
	return c.raw.SetReadDeadline(t)
}

func (c *InPlaceTLS13Conn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.userWriteDeadline = t
	return c.raw.SetWriteDeadline(t)
}

func upgradeServerInPlaceREALITYCore(clientConn stdnet.Conn, echCtx *unmaskedECHContext, deferFlush bool) (*InPlaceTLS13Conn, error) {
	if echCtx == nil || !echCtx.clientSupportsInPlace || len(echCtx.sharedECH) != 32 {
		return nil, errors.New("in-place upgrade not supported by client")
	}
	var ksBuf [8]uint16
	groups := parseClientKeyShareGroups(echCtx.keyShareData, ksBuf[:0])
	suiteID, groupID, ok := pickInPlaceParams(echCtx.cipherSuites, groups)
	if !ok {
		return nil, errors.New("no compatible TLS 1.3 cipher suite or key_share group")
	}
	suite, ok := getTLS13Suite(suiteID)
	if !ok {
		return nil, errors.New("unsupported cipher suite")
	}

	chHS := echCtx.maskedCH[5:]
	if echCtx.upgradeTag == [16]byte{} && echCtx.authKey == [32]byte{} {
		tag, authKey, visionUUID, dErr := DeriveInPlaceUpgradeMaterial(echCtx.sharedECH, echCtx.salt[:], chHS)
		if dErr != nil {
			return nil, dErr
		}
		echCtx.upgradeTag = tag
		echCtx.authKey = authKey
		echCtx.visionUUID = visionUUID
	}

	srvPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	cliEphPub, err := ecdh.X25519().NewPublicKey(echCtx.ephPub[:])
	if err != nil {
		return nil, err
	}
	sharedEB, err := srvPriv.ECDH(cliEphPub)
	if err != nil {
		return nil, err
	}

	overrideSecret, err := deriveInPlaceOverrideSecret(sharedEB, echCtx.sharedECH, echCtx.salt[:], chHS, suite.hashLen)
	if err != nil {
		return nil, err
	}

	shHS, err := buildInPlaceServerHello(echCtx.upgradeTag, echCtx.sessionID, suiteID, groupID, srvPriv.PublicKey().Bytes())
	if err != nil {
		return nil, err
	}

	th := suite.hashFn()
	th.Write(chHS)
	th.Write(shHS)
	transcriptSH := th.Sum(nil)

	eeHS := buildInPlaceEncryptedExtensionsFromRaw(echCtx.alpnData)
	certHS := buildInPlaceCertificateMsg(echCtx.authKey)
	th.Write(eeHS)
	th.Write(certHS)
	transcriptCert := th.Sum(nil)

	cvHS, err := buildInPlaceCertificateVerifyMsg(transcriptCert)
	if err != nil {
		return nil, err
	}
	th.Write(cvHS)
	transcriptCV := th.Sum(nil)

	hsSched, err := computeTLS13HandshakeSchedule(suite, overrideSecret, transcriptSH)
	if err != nil {
		return nil, err
	}
	sfHS := buildInPlaceFinishedMsg(hsSched.serverFinished, transcriptCV, suite.hashFn)
	th.Write(sfHS)
	transcriptSF := th.Sum(nil)

	clientApp, serverApp, err := deriveTLS13AppSecrets(suite, hsSched.masterSecret, transcriptSF)
	if err != nil {
		return nil, err
	}
	expectedClientFin := computeFinishedHMAC(suite.hashFn, hsSched.clientFinished, transcriptSF)

	serverHSState, err := newTLS13TrafficState(suite, hsSched.serverHS)
	if err != nil {
		return nil, err
	}
	clientHSState, err := newTLS13TrafficState(suite, hsSched.clientHS)
	if err != nil {
		return nil, err
	}
	serverAppState, err := newTLS13TrafficState(suite, serverApp)
	if err != nil {
		return nil, err
	}
	clientAppState, err := newTLS13TrafficState(suite, clientApp)
	if err != nil {
		return nil, err
	}

	// Coalesce {EE, Cert, CV, Finished} into ONE encrypted record with randomized padding [2400..4200]
	// to defeat 4-record tuple fingerprinting and Ed25519 CertificateVerify size analysis.
	hsFlight := make([]byte, 0, len(eeHS)+len(certHS)+len(cvHS)+len(sfHS))
	hsFlight = append(hsFlight, eeHS...)
	hsFlight = append(hsFlight, certHS...)
	hsFlight = append(hsFlight, cvHS...)
	hsFlight = append(hsFlight, sfHS...)

	var rb [2]byte
	if _, err := rand.Read(rb[:]); err != nil {
		return nil, err
	}
	targetPlainLen := 2400 + int(binary.BigEndian.Uint16(rb[:]))%1801
	padLen := 0
	if len(hsFlight) < targetPlainLen {
		padLen = targetPlainLen - len(hsFlight)
	}

	flight := make([]byte, 0, 5+len(shHS)+6+5+len(hsFlight)+padLen+1+serverHSState.aead.Overhead()+256)
	flight = appendPlaintextTLSRecord(flight, tlsRecHandshake, shHS)
	if len(echCtx.sessionID) > 0 {
		flight = append(flight, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	}
	flight, err = serverHSState.sealRecordInto(flight, tlsRecHandshake, hsFlight, padLen)
	if err != nil {
		return nil, err
	}

	c := &InPlaceTLS13Conn{
		raw:               clientConn,
		cipher:            suiteID,
		readState:         clientAppState,
		writeState:        serverAppState,
		expectClientHS:    &clientHSState,
		expectedClientFin: expectedClientFin,
		clientFinTimeout:  probeServerHelloTimeout,
		hasSessionID:      len(echCtx.sessionID) > 0,
	}
	if deferFlush {
		c.pendingFlight = flight
		c.hasPendingFlight.Store(true)
	} else {
		_ = clientConn.SetWriteDeadline(time.Now().Add(probeServerHelloTimeout))
		_, wErr := writeAll(clientConn, flight)
		_ = clientConn.SetWriteDeadline(time.Time{})
		if wErr != nil {
			return nil, wErr
		}
	}
	return c, nil
}

// UpgradeServerInPlaceREALITY converts clientConn in-place into a compliant TLS 1.3 REALITY
// server connection backed by sharedECH (from ECH extension) and a fresh server X25519 key_share.
func UpgradeServerInPlaceREALITY(clientConn stdnet.Conn, echCtx *unmaskedECHContext) (*InPlaceTLS13Conn, error) {
	return upgradeServerInPlaceREALITYCore(clientConn, echCtx, false)
}

func extractClientHelloSessionID(maskedCH []byte) []byte {
	if len(maskedCH) < 5+4+35 {
		return nil
	}
	sidPos := 5 + 4 + 2 + 32
	sidLen := int(maskedCH[sidPos])
	if sidPos+1+sidLen > len(maskedCH) {
		return nil
	}
	return maskedCH[sidPos+1 : sidPos+1+sidLen]
}

func parseInPlaceServerHello(shHS []byte, expectedSessionID []byte) (cipherSuite uint16, sessionID []byte, serverPubBytes [32]byte, err error) {
	if len(shHS) < 4+40 || shHS[0] != tlsHSTypeServerHello {
		return 0, nil, serverPubBytes, errors.New("tls13: invalid ServerHello")
	}
	hsLen := int(shHS[1])<<16 | int(shHS[2])<<8 | int(shHS[3])
	if 4+hsLen != len(shHS) {
		return 0, nil, serverPubBytes, errors.New("tls13: ServerHello length mismatch")
	}
	body := shHS[4:]
	if body[0] != 0x03 || body[1] != 0x03 {
		return 0, nil, serverPubBytes, errors.New("tls13: invalid ServerHello legacy_version")
	}
	if bytes.Equal(body[2:34], hrrMagicRandom[:]) || bytes.Equal(body[26:33], downgradeSentinelPrefix) {
		return 0, nil, serverPubBytes, errors.New("tls13: unexpected ServerHello random sentinel")
	}
	pos := 2 + 32
	sidLen := int(body[pos])
	pos++
	if pos+sidLen+3 > len(body) {
		return 0, nil, serverPubBytes, errors.New("tls13: truncated ServerHello sessionID")
	}
	sessionID = body[pos : pos+sidLen]
	if !bytes.Equal(sessionID, expectedSessionID) {
		return 0, nil, serverPubBytes, errors.New("tls13: ServerHello session_id echo mismatch")
	}
	pos += sidLen
	cipherSuite = binary.BigEndian.Uint16(body[pos : pos+2])
	if body[pos+2] != 0x00 {
		return 0, nil, serverPubBytes, errors.New("tls13: invalid ServerHello compression_method")
	}
	pos += 3
	if pos+2 > len(body) {
		return 0, nil, serverPubBytes, errors.New("tls13: missing ServerHello extensions")
	}
	extLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extLen != len(body) {
		return 0, nil, serverPubBytes, errors.New("tls13: ServerHello extension length mismatch")
	}
	end := pos + extLen
	var sawTLS13, sawKS bool
	for pos < end {
		if pos+4 > end {
			return 0, nil, serverPubBytes, errors.New("tls13: truncated ServerHello extension header")
		}
		typ := binary.BigEndian.Uint16(body[pos : pos+2])
		dLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+dLen > end {
			return 0, nil, serverPubBytes, errors.New("tls13: truncated ServerHello extension")
		}
		data := body[pos : pos+dLen]
		pos += dLen
		switch typ {
		case extSupportedVersions:
			if sawTLS13 {
				return 0, nil, serverPubBytes, errors.New("tls13: duplicate supported_versions extension")
			}
			if len(data) != 2 || binary.BigEndian.Uint16(data) != 0x0304 {
				return 0, nil, serverPubBytes, errors.New("tls13: invalid supported_versions in ServerHello")
			}
			sawTLS13 = true
		case tlsExtKeyShare:
			if sawKS {
				return 0, nil, serverPubBytes, errors.New("tls13: duplicate key_share extension")
			}
			if len(data) < 4 {
				return 0, nil, serverPubBytes, errors.New("tls13: short ServerHello key_share")
			}
			grp := binary.BigEndian.Uint16(data[0:2])
			kLen := int(binary.BigEndian.Uint16(data[2:4]))
			if 4+kLen != len(data) {
				return 0, nil, serverPubBytes, errors.New("tls13: ServerHello key_share len mismatch")
			}
			if grp == tlsGroupX25519 && kLen == 32 {
				copy(serverPubBytes[:], data[4:])
				sawKS = true
			} else if grp == tlsGroupX25519MLKEM768 && kLen == mlkem768CiphertextBytes+32 {
				copy(serverPubBytes[:], data[4+mlkem768CiphertextBytes:])
				sawKS = true
			} else {
				return 0, nil, serverPubBytes, fmt.Errorf("tls13: unsupported key_share group 0x%04x len=%d", grp, kLen)
			}
		}
	}
	if !sawTLS13 || !sawKS {
		return 0, nil, serverPubBytes, errors.New("tls13: missing supported_versions or key_share in ServerHello")
	}
	return cipherSuite, sessionID, serverPubBytes, nil
}

// UpgradeClientInPlaceREALITY finishes the TLS 1.3 handshake in-place on rawConn using prefixBytes
// leftover from ServerHello probing, already-transmitted MaskedCH, already-received ServerHello, and ECHMaskSession.
func UpgradeClientInPlaceREALITY(rawConn stdnet.Conn, prefixBytes []byte, sess *ECHMaskSession, shRecord []byte, timeout time.Duration) (*InPlaceTLS13Conn, error) {
	if sess == nil || sess.EphPriv == nil || len(sess.SharedECH) != 32 || len(sess.MaskedCH) < 9 || len(shRecord) < 49 {
		return nil, errors.New("invalid in-place client upgrade parameters")
	}
	if sess.PRK != [32]byte{} && sess.AuthKey == [32]byte{} {
		authKey, visionUUID, dErr := DeriveInPlaceAuthAndVision(sess.PRK, sess.CHHash)
		if dErr != nil {
			return nil, dErr
		}
		sess.AuthKey = authKey
		sess.VisionUUID = visionUUID
	}
	if timeout > 0 {
		_ = rawConn.SetReadDeadline(time.Now().Add(timeout))
		defer func() { _ = rawConn.SetReadDeadline(time.Time{}) }()
	}

	shHS := shRecord[5:]
	cipherSuite, sessionID, srvPubBytes, err := parseInPlaceServerHello(shHS, extractClientHelloSessionID(sess.MaskedCH))
	if err != nil {
		return nil, err
	}
	suite, ok := getTLS13Suite(cipherSuite)
	if !ok {
		return nil, fmt.Errorf("tls13: unsupported cipher suite 0x%04x", cipherSuite)
	}
	srvPub, err := ecdh.X25519().NewPublicKey(srvPubBytes[:])
	if err != nil {
		return nil, err
	}
	sharedEB, err := sess.EphPriv.ECDH(srvPub)
	if err != nil {
		return nil, err
	}

	chHS := sess.MaskedCH[5:]
	chHash := sess.CHHash
	if chHash == [32]byte{} {
		chHash = sha256.Sum256(chHS)
	}
	overrideSecret, err := deriveInPlaceOverrideSecretWithHash(sharedEB, sess.SharedECH, sess.Salt[:], chHash, suite.hashLen)
	if err != nil {
		return nil, err
	}

	th := suite.hashFn()
	th.Write(chHS)
	th.Write(shHS)
	transcriptSH := th.Sum(nil)

	hsSched, err := computeTLS13HandshakeSchedule(suite, overrideSecret, transcriptSH)
	if err != nil {
		return nil, err
	}
	serverHSState, err := newTLS13TrafficState(suite, hsSched.serverHS)
	if err != nil {
		return nil, err
	}
	clientHSState, err := newTLS13TrafficState(suite, hsSched.clientHS)
	if err != nil {
		return nil, err
	}

	c := &InPlaceTLS13Conn{
		raw:          rawConn,
		cipher:       cipherSuite,
		hasSessionID: len(sessionID) > 0,
	}
	if len(prefixBytes) > 0 {
		c.ensureRawBuf(len(prefixBytes))
		copy(c.rawBuf, prefixBytes)
		c.rawEnd = len(prefixBytes)
	}

	var hsStream []byte
	var leafPub ed25519.PublicKey
	var sawCCS, sawEncHS, sawEE, sawCert, sawCV, sawFin bool
	var certVerifyTranscript []byte
	var serverFinTranscript []byte

	for !sawFin {
		recType, hdr, body, rerr := c.readRawRecord()
		if rerr != nil {
			return nil, rerr
		}
		if recType == tlsRecChangeCipherSpec {
			if sawCCS || sawEncHS || len(body) != 1 || body[0] != 0x01 {
				return nil, errors.New("tls13: invalid or unexpected CCS during server flight")
			}
			sawCCS = true
			continue
		}
		if recType != tlsRecAppData {
			return nil, fmt.Errorf("tls13: unexpected record type 0x%02x during server flight", recType)
		}
		innerType, pt, oerr := serverHSState.openRecord(hdr[:], body)
		if oerr != nil {
			return nil, fmt.Errorf("tls13: server handshake decrypt failed: %w", oerr)
		}
		if innerType != tlsRecHandshake {
			return nil, fmt.Errorf("tls13: unexpected inner content type 0x%02x", innerType)
		}
		if len(pt) == 0 {
			return nil, errors.New("tls13: empty handshake record in server flight")
		}
		sawEncHS = true
		if len(hsStream)+len(pt) > maxInPlaceHSStream {
			return nil, errors.New("tls13: server handshake stream exceeds limit")
		}
		hsStream = append(hsStream, pt...)

		for len(hsStream) >= 4 {
			msgLen := int(hsStream[1])<<16 | int(hsStream[2])<<8 | int(hsStream[3])
			totalMsg := 4 + msgLen
			if totalMsg > maxInPlaceHSStream {
				return nil, errors.New("tls13: server handshake message exceeds limit")
			}
			if len(hsStream) < totalMsg {
				break
			}
			msg := hsStream[:totalMsg]
			hsStream = hsStream[totalMsg:]

			switch msg[0] {
			case tlsHSTypeEncryptedExtensions:
				if sawEE {
					return nil, errors.New("tls13: duplicate EncryptedExtensions")
				}
				sawEE = true
				th.Write(msg)
			case tlsHSTypeCertificate:
				if !sawEE || sawCert {
					return nil, errors.New("tls13: unexpected Certificate order")
				}
				sawCert = true
				certDER, err := parseInPlaceCertificateEntry(msg[4:])
				if err != nil {
					return nil, err
				}
				cert, err := x509.ParseCertificate(certDER)
				if err != nil {
					return nil, err
				}
				pub, ok := cert.PublicKey.(ed25519.PublicKey)
				if !ok {
					return nil, errors.New("tls13: REALITY cert key is not Ed25519")
				}
				mac := hmac.New(sha512.New, sess.AuthKey[:])
				mac.Write(pub)
				if !hmac.Equal(mac.Sum(nil), cert.Signature) {
					return nil, errors.New("tls13: REALITY authentication HMAC failed")
				}
				leafPub = pub
				th.Write(msg)
				certVerifyTranscript = th.Sum(nil)
			case tlsHSTypeCertificateVerify:
				if !sawCert || sawCV || len(msg) < 8 {
					return nil, errors.New("tls13: unexpected CertificateVerify")
				}
				sawCV = true
				alg := binary.BigEndian.Uint16(msg[4:6])
				sigLen := int(binary.BigEndian.Uint16(msg[6:8]))
				if alg != tlsSigEd25519 || 8+sigLen != len(msg) {
					return nil, errors.New("tls13: invalid CertificateVerify format")
				}
				var msgBuf [162]byte
				if !ed25519.Verify(leafPub, buildCertVerifyInput(&msgBuf, certVerifyTranscript), msg[8:]) {
					return nil, errors.New("tls13: CertificateVerify Ed25519 signature invalid")
				}
				th.Write(msg)
				serverFinTranscript = th.Sum(nil)
			case tlsHSTypeFinished:
				if !sawCV || sawFin {
					return nil, errors.New("tls13: unexpected Finished")
				}
				expectedSF := computeFinishedHMAC(suite.hashFn, hsSched.serverFinished, serverFinTranscript)
				if !hmac.Equal(msg[4:], expectedSF) {
					return nil, errors.New("tls13: server Finished verification failed")
				}
				th.Write(msg)
				sawFin = true
			default:
				return nil, fmt.Errorf("tls13: unexpected handshake message type %d", msg[0])
			}
			if sawFin && len(hsStream) > 0 {
				return nil, errors.New("tls13: trailing handshake bytes after server Finished")
			}
		}
	}

	transcriptSF := th.Sum(nil)
	clientApp, serverApp, err := deriveTLS13AppSecrets(suite, hsSched.masterSecret, transcriptSF)
	if err != nil {
		return nil, err
	}
	c.readState, err = newTLS13TrafficState(suite, serverApp)
	if err != nil {
		return nil, err
	}
	c.writeState, err = newTLS13TrafficState(suite, clientApp)
	if err != nil {
		return nil, err
	}

	cfHS := buildInPlaceFinishedMsg(hsSched.clientFinished, transcriptSF, suite.hashFn)
	var outBuf [128]byte
	out := outBuf[:0]
	if c.hasSessionID {
		out = append(out, 0x14, 0x03, 0x03, 0x00, 0x01, 0x01)
	}
	out, err = clientHSState.sealRecordInto(out, tlsRecHandshake, cfHS, 0)
	if err != nil {
		return nil, err
	}
	if timeout > 0 {
		_ = rawConn.SetWriteDeadline(time.Now().Add(timeout))
		defer func() { _ = rawConn.SetWriteDeadline(time.Time{}) }()
	}
	if _, err := writeAll(rawConn, out); err != nil {
		return nil, err
	}
	return c, nil
}

func parseInPlaceCertificateEntry(body []byte) ([]byte, error) {
	if len(body) < 1+3 || body[0] != 0 {
		return nil, errors.New("tls13: invalid Certificate request context")
	}
	pos := 1
	listLen := int(body[pos])<<16 | int(body[pos+1])<<8 | int(body[pos+2])
	pos += 3
	if pos+listLen != len(body) || listLen < 5 {
		return nil, errors.New("tls13: certificate_list length mismatch")
	}
	certLen := int(body[pos])<<16 | int(body[pos+1])<<8 | int(body[pos+2])
	pos += 3
	if certLen <= 0 || pos+certLen+2 > len(body) {
		return nil, errors.New("tls13: truncated certificate_data")
	}
	return body[pos : pos+certLen], nil
}
