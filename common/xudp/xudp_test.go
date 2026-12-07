package xudp

import (
	"testing"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

func TestXudpReadWrite(t *testing.T) {
	addr, _ := net.ParseDestination("tcp:127.0.0.1:1345")
	mb := make(buf.MultiBuffer, 0, 16)
	m := buf.MultiBufferContainer{
		MultiBuffer: mb,
	}
	var arr [8]byte
	writer := NewPacketWriter(&m, addr, arr)

	source := make(buf.MultiBuffer, 0, 16)
	b := buf.New()
	b.WriteByte('a')
	b.UDP = &addr
	source = append(source, b)
	writer.WriteMultiBuffer(source)

	reader := NewPacketReader(&m)
	dest, err := reader.ReadMultiBuffer()
	common.Must(err)
	if dest[0].Byte(0) != 'a' {
		t.Error("failed to parse xudp buffer")
	}
	if dest[0].UDP.Port != 1345 {
		t.Error("failed to parse xudp buffer")
	}
}

func TestXudpBurstCoalesce(t *testing.T) {
	// Client-side NewPacketReader expects StatusKeep/KeepAlive frames (server replies);
	// initialize PacketWriter with Network_TCP as in TestXudpReadWrite to emit StatusKeep frames.
	streamDest, _ := net.ParseDestination("tcp:127.0.0.1:1345")
	udpAddr, _ := net.ParseDestination("udp:127.0.0.1:1345")
	var m buf.MultiBufferContainer
	var arr [8]byte
	writer := NewPacketWriter(&m, streamDest, arr)

	var source buf.MultiBuffer
	for i := byte(0); i < 4; i++ {
		b := buf.New()
		b.Write([]byte{'p', 'k', 't', i})
		b.UDP = &udpAddr
		source = append(source, b)
	}
	if err := writer.WriteMultiBuffer(source); err != nil {
		t.Fatalf("WriteMultiBuffer: %v", err)
	}
	if len(m.MultiBuffer) != 1 {
		t.Fatalf("expected 4 small UDP packets coalesced into 1 buffer, got %d buffers", len(m.MultiBuffer))
	}

	reader := NewPacketReader(&m)
	var got [][]byte
	for len(got) < 4 {
		mb, err := reader.ReadMultiBuffer()
		if err != nil {
			t.Fatalf("ReadMultiBuffer: %v", err)
		}
		for _, b := range mb {
			got = append(got, append([]byte(nil), b.Bytes()...))
		}
		buf.ReleaseMulti(mb)
	}
	for i := byte(0); i < 4; i++ {
		if len(got[i]) != 4 || got[i][3] != i {
			t.Fatalf("packet %d mismatch: %v", i, got[i])
		}
	}
}

func BenchmarkXrayXUDPPacketBurst(b *testing.B) {
	streamDest, _ := net.ParseDestination("tcp:127.0.0.1:1345")
	udpAddr, _ := net.ParseDestination("udp:127.0.0.1:1345")
	var arr [8]byte
	var m buf.MultiBufferContainer
	b.ReportAllocs()
	for b.Loop() {
		m.MultiBuffer = buf.ReleaseMulti(m.MultiBuffer)
		writer := NewPacketWriter(&m, streamDest, arr)
		var src buf.MultiBuffer
		for i := 0; i < 4; i++ {
			p := buf.New()
			p.WriteString("hello-udp-burst")
			p.UDP = &udpAddr
			src = append(src, p)
		}
		if err := writer.WriteMultiBuffer(src); err != nil {
			b.Fatal(err)
		}
		reader := NewPacketReader(&m)
		for range 4 {
			mb, err := reader.ReadMultiBuffer()
			if err != nil {
				b.Fatal(err)
			}
			buf.ReleaseMulti(mb)
		}
	}
}
