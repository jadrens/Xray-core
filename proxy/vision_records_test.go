package proxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	realitytls "github.com/xtls/reality"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/internet/reality"
)

type visionTestReader struct {
	reads []buf.MultiBuffer
}

func (r *visionTestReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if len(r.reads) == 0 {
		return nil, io.EOF
	}
	next := r.reads[0]
	r.reads = r.reads[1:]
	return next, nil
}

func visionTestRecord(typ, version byte, length int) []byte {
	record := make([]byte, 5+length)
	record[0], record[1], record[2] = typ, 3, version
	binary.BigEndian.PutUint16(record[3:5], uint16(length))
	return record
}

func visionTestFrame(command byte, content []byte) []byte {
	frame := []byte{command, 0, 0, 0, 0}
	binary.BigEndian.PutUint16(frame[1:3], uint16(len(content)))
	return append(frame, content...)
}

func newVisionTestReader(t *testing.T, protected []buf.MultiBuffer, raw []byte) (*VisionReader, net.Conn, []byte) {
	t.Helper()
	peer, server := net.Pipe()
	t.Cleanup(func() {
		peer.Close()
		server.Close()
		for _, mb := range protected {
			buf.ReleaseMulti(mb)
		}
	})
	deadline := time.Now().Add(5 * time.Second)
	server.SetDeadline(deadline)
	peer.SetDeadline(deadline)
	uuid := []byte("0123456789abcdef")
	source := &visionTestReader{reads: protected}
	// Only the protected reader is supplied by the test. The direct path uses
	// the production REALITY wrapper, read-ahead buffer, and underlying socket.
	outer := &reality.Conn{Conn: realitytls.Client(server, &realitytls.Config{})}
	rawInput := bytes.NewBuffer(raw)
	return NewVisionReader(source, NewTrafficState(uuid), true, context.Background(), outer,
		new(bytes.Reader), &rawInput, nil), peer, uuid
}

func requireVisionRead(t *testing.T, r *VisionReader, want []byte, wantErr error) {
	t.Helper()
	mb, err := r.ReadMultiBuffer()
	defer buf.ReleaseMulti(mb)
	got := make([]byte, mb.Len())
	mb.Copy(got)
	if !errors.Is(err, wantErr) || !bytes.Equal(got, want) {
		t.Fatalf("read %d bytes, error %v, want %d bytes, error %v", len(got), err, len(want), wantErr)
	}
}

func TestRealityVisionAcceptsSplitDirectTransition(t *testing.T) {
	hello := visionTestRecord(22, 1, 8)
	protectedRecord := visionTestRecord(23, 3, 32)
	rawRecord := visionTestRecord(23, 3, (1<<14)+256)
	nextRawRecord := visionTestRecord(23, 3, 17)
	protected := make([]buf.MultiBuffer, 4)
	r, peer, uuid := newVisionTestReader(t, protected, rawRecord[:3])
	protected[0] = buf.MergeBytes(nil, append(uuid, visionTestFrame(CommandPaddingContinue, append(hello, protectedRecord[:3]...))...))
	frame := visionTestFrame(CommandPaddingDirect, protectedRecord[3:])
	protected[1] = buf.MergeBytes(nil, frame[:1])
	protected[2] = buf.MergeBytes(nil, frame[1:6])
	protected[3] = buf.MergeBytes(nil, frame[6:])

	requireVisionRead(t, r, append(hello, protectedRecord[:3]...), nil)
	requireVisionRead(t, r, nil, nil)
	requireVisionRead(t, r, protectedRecord[3:4], nil)
	requireVisionRead(t, r, protectedRecord[4:], nil)
	if !r.trafficState.Inbound.UplinkReaderDirectCopy {
		t.Fatal("direct mode was not enabled")
	}

	done := make(chan error, 1)
	go func() {
		_, err := peer.Write(append(rawRecord[3:], nextRawRecord...))
		done <- err
		peer.Close()
	}()
	var got []byte
	for {
		mb, err := r.ReadMultiBuffer()
		for _, b := range mb {
			got = append(got, b.Bytes()...)
		}
		buf.ReleaseMulti(mb)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, append(rawRecord, nextRawRecord...)) {
		t.Fatalf("direct mode returned %d bytes with incorrect record contents", len(got))
	}
}

func TestRealityVisionRejectsInvalidDirectTransition(t *testing.T) {
	record := visionTestRecord(23, 3, 32)
	for _, tc := range []struct {
		name    string
		content []byte
		tail    []byte
		extra   []byte
		input   []byte
	}{
		{name: "empty inner stream"},
		{name: "partial header", content: record[:4]},
		{name: "partial payload", content: record[:len(record)-1]},
		{name: "plaintext only", content: visionTestRecord(22, 1, 20)},
		{name: "non TLS prefix", content: append([]byte("invalid"), record...)},
		{name: "trailing protected bytes", content: record, tail: record},
		{name: "trailing protected buffer", content: record, extra: record},
		{name: "trailing buffered plaintext", content: record, input: record},
	} {
		t.Run(tc.name, func(t *testing.T) {
			protected := make([]buf.MultiBuffer, 1)
			r, peer, uuid := newVisionTestReader(t, protected, record)
			frame := append(visionTestFrame(CommandPaddingDirect, tc.content), tc.tail...)
			protected[0] = buf.MergeBytes(nil, append(uuid, frame...))
			if tc.extra != nil {
				protected[0] = append(protected[0], buf.MergeBytes(nil, tc.extra)...)
			}
			r.input.Reset(tc.input)
			requireVisionRead(t, r, nil, errVisionDirectBoundary)
			if r.trafficState.Inbound.UplinkReaderDirectCopy {
				t.Fatal("invalid command enabled direct mode")
			}
			if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatalf("peer did not observe close: %v", err)
			}
		})
	}
}

func TestRealityVisionRejectsInvalidRawReadAhead(t *testing.T) {
	protected := make([]buf.MultiBuffer, 1)
	r, peer, uuid := newVisionTestReader(t, protected, visionTestRecord(22, 3, 17))
	record := visionTestRecord(23, 3, 32)
	protected[0] = buf.MergeBytes(nil, append(uuid, visionTestFrame(CommandPaddingDirect, record)...))
	requireVisionRead(t, r, record, errVisionDirectRecord)
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("peer did not observe close: %v", err)
	}
}

func TestRealityVisionDirectPreservesCompletePrefix(t *testing.T) {
	record := visionTestRecord(23, 3, 32)
	badHeader := visionTestRecord(22, 3, 17)[:5]
	protected := make([]buf.MultiBuffer, 1)
	raw := append(append(append([]byte(nil), record...), badHeader...), record...)
	r, _, uuid := newVisionTestReader(t, protected, raw)
	protected[0] = buf.MergeBytes(nil, append(uuid, visionTestFrame(CommandPaddingDirect, record)...))
	requireVisionRead(t, r, append(record, record...), errVisionDirectRecord)
	requireVisionRead(t, r, nil, errVisionDirectRecord)
}

func TestVisionWriterTracksRecordBoundariesAcrossWrites(t *testing.T) {
	for _, endsAtBoundary := range []bool{false, true} {
		uuid := []byte("0123456789abcdef")
		state := NewTrafficState(uuid)
		state.IsTLS = true
		state.IsTLS12orAbove = true
		state.EnableXtls = true
		state.NumberOfPacketToFilter = 0
		var output buf.MultiBufferContainer
		w := NewVisionWriter(&output, state, true, context.Background(), nil, nil, nil)
		record := visionTestRecord(23, 3, 32)
		first, second := record[:3], record[3:]
		if !endsAtBoundary {
			// The next write looks like a whole record but starts inside the previous body.
			first = visionTestRecord(23, 3, 128)[:5]
			second = record
		}
		for _, data := range [][]byte{first, second} {
			if err := w.WriteMultiBuffer(buf.MergeBytes(nil, data)); err != nil {
				t.Fatal(err)
			}
		}
		mb, err := output.ReadMultiBuffer()
		if err != nil || len(mb) != 2 {
			t.Fatalf("got %d Vision frames, %v", len(mb), err)
		}
		defer buf.ReleaseMulti(mb)
		if got := mb[0].Bytes()[len(uuid)]; got != CommandPaddingContinue {
			t.Fatalf("first frame command = %d", got)
		}
		want := byte(CommandPaddingContinue)
		if endsAtBoundary {
			want = CommandPaddingDirect
		}
		if got := mb[1].Bytes()[0]; got != want {
			t.Fatalf("second frame command = %d, want %d", got, want)
		}
	}
}

func TestRealityVisionRejectsInvalidDirectRecords(t *testing.T) {
	record := visionTestRecord(23, 3, 32)
	for _, tc := range []struct {
		name string
		raw  []byte
		err  error
	}{
		{name: "wrong type", raw: visionTestRecord(22, 3, 17), err: errVisionDirectRecord},
		{name: "wrong version", raw: visionTestRecord(23, 1, 17), err: errVisionDirectRecord},
		{name: "short ciphertext", raw: visionTestRecord(23, 3, 16), err: errVisionDirectRecord},
		{name: "oversized ciphertext", raw: visionTestRecord(23, 3, (1<<14)+257)[:5], err: errVisionDirectRecord},
		{name: "truncated ciphertext", raw: record[:len(record)-1], err: io.ErrUnexpectedEOF},
	} {
		t.Run(tc.name, func(t *testing.T) {
			protected := make([]buf.MultiBuffer, 1)
			r, peer, uuid := newVisionTestReader(t, protected, nil)
			protected[0] = buf.MergeBytes(nil, append(uuid, visionTestFrame(CommandPaddingDirect, record)...))
			requireVisionRead(t, r, record, nil)
			done := make(chan struct{})
			go func() {
				defer close(done)
				peer.Write(tc.raw)
				peer.Close()
			}()
			if tc.err == io.ErrUnexpectedEOF {
				requireVisionRead(t, r, nil, nil)
			}
			requireVisionRead(t, r, nil, tc.err)
			requireVisionRead(t, r, nil, tc.err)
			<-done
		})
	}
}

func TestRealityVisionKeepsNonTLSWithoutDirect(t *testing.T) {
	payload := []byte("non-TLS traffic")
	protected := make([]buf.MultiBuffer, 1)
	r, _, uuid := newVisionTestReader(t, protected, nil)
	protected[0] = buf.MergeBytes(nil, append(uuid, visionTestFrame(CommandPaddingEnd, payload)...))
	requireVisionRead(t, r, payload, nil)
	requireVisionRead(t, r, nil, io.EOF)
}
