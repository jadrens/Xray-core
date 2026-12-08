package proxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"

	"github.com/xtls/xray-core/common/buf"
	xerrors "github.com/xtls/xray-core/common/errors"
)

var (
	errVisionDirectBoundary = errors.New("vision: uplink direct copy requires an inner TLS 1.3 record boundary")
	errVisionDirectRecord   = errors.New("vision: invalid uplink direct TLS 1.3 record header")
)

type visionTLSRecords struct {
	header         [5]byte
	headerBytes    int
	bodyRemaining  int
	lastCiphertext bool
	sawAppData     bool
	invalid        bool
}

type visionUplinkRecords struct {
	visionTLSRecords
	// Direct data is forwarded only once a complete record is available.
	pending buf.MultiBuffer
	err     error
}

func (r *visionTLSRecords) atCiphertextBoundary() bool {
	return !r.invalid && r.headerBytes == 0 && r.lastCiphertext
}

// scan returns the offset just after the last complete record in data.
// Before direct copy, the stream can also contain plaintext handshake records.
func (r *visionTLSRecords) scan(data []byte, direct bool) (complete int) {
	for offset := 0; offset < len(data) && !r.invalid; {
		if r.headerBytes < len(r.header) {
			n := copy(r.header[r.headerBytes:], data[offset:])
			r.headerBytes += n
			offset += n
			if r.headerBytes < len(r.header) {
				break
			}
			size := int(binary.BigEndian.Uint16(r.header[3:]))
			// Vision enables direct copy for TLS 1.3 suites with 16-byte tags.
			r.lastCiphertext = bytes.Equal(r.header[:3], TlsApplicationDataStart) &&
				size >= 17 && size <= (1<<14)+256
			if (direct && !r.lastCiphertext) || r.header[0] < 20 || r.header[0] > 24 ||
				r.header[1] != 3 || r.header[2] > 3 || size > (1<<14)+2048 {
				r.invalid = true
				break
			}
			if r.header[0] == 0x17 && r.header[1] == 0x03 && r.header[2] >= 0x01 && r.header[2] <= 0x03 {
				r.sawAppData = true
			}
			r.bodyRemaining = size
		}
		n := min(r.bodyRemaining, len(data)-offset)
		r.bodyRemaining -= n
		offset += n
		if r.bodyRemaining == 0 {
			r.headerBytes = 0
			complete = offset
		}
	}
	return complete
}

func (w *VisionReader) validateDirectUplink(buffer buf.MultiBuffer, err error) (buf.MultiBuffer, error) {
	r := w.uplinkRecords
	var ready buf.MultiBuffer
	for i, b := range buffer {
		if b.IsEmpty() {
			b.Release()
			continue
		}
		data := b.Bytes()
		complete := r.scan(data, true)
		if complete > 0 && !r.pending.IsEmpty() {
			ready, r.pending = buf.MergeMulti(ready, r.pending)
		}
		if r.invalid {
			if complete > 0 {
				ready = buf.MergeBytes(ready, data[:complete])
			}
			buf.ReleaseMulti(buffer[i:])
			return ready, w.rejectDirectUplink(errVisionDirectRecord)
		}
		if complete == len(data) {
			ready = append(ready, b)
			continue
		}
		if complete == 0 {
			r.pending = append(r.pending, b)
			continue
		}
		tailLen := len(data) - complete
		if complete <= tailLen {
			ready = buf.MergeBytes(ready, data[:complete])
			b.Advance(int32(complete))
			r.pending = append(r.pending, b)
		} else {
			tail := buf.New()
			_, _ = tail.Write(data[complete:])
			b.Resize(0, int32(complete))
			ready = append(ready, b)
			r.pending = append(r.pending, tail)
		}
	}
	if errors.Is(err, io.EOF) && !r.pending.IsEmpty() {
		return ready, w.rejectDirectUplink(io.ErrUnexpectedEOF)
	}
	return ready, err
}

func (w *VisionReader) rejectDirectUplink(err error) error {
	w.uplinkRecords.err = err
	w.uplinkRecords.pending = buf.ReleaseMulti(w.uplinkRecords.pending)
	xerrors.LogInfoInner(w.ctx, err, "closing REALITY connection after invalid Vision uplink")
	SuppressOuterCloseNotify(w.conn)
	_ = w.conn.Close()
	return err
}
