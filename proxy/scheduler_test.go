package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

func TestVisionSeedPaddingFitsFrame(t *testing.T) {
	vision := NewVisionWriter(nil, NewTrafficState(make([]byte, 16)), true, context.Background(), nil, nil, nil)
	vision.SetVisionSeed(VisionSeedConfig{LongMin: 2048, LongMax: 2048, Packets: 1})
	count := 0
	payload := buf.New()
	payload.Extend(buf.Size - 30)
	frame := vision.pad(payload, CommandPaddingEnd, true, &count)
	defer frame.Release()
	if frame.Len() != buf.Size || count != 1 || vision.seed.remaining != 0 {
		t.Fatalf("unexpected frame len=%d count=%d remaining=%d", frame.Len(), count, vision.seed.remaining)
	}
	if got := binary.BigEndian.Uint16(frame.Bytes()[19:21]); got != 9 {
		t.Fatalf("encoded padding=%d, want 9", got)
	}
}

type seedFrameWriter struct {
	writes []int
}

func (w *seedFrameWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.writes = append(w.writes, len(mb))
	buf.ReleaseMulti(mb)
	return nil
}

func TestVisionSeedWriterSchedulesOnlyPrefix(t *testing.T) {
	out := new(seedFrameWriter)
	vision := NewVisionWriter(out, NewTrafficState(nil), true, context.Background(), nil, nil, nil)
	vision.SetVisionSeed(VisionSeedConfig{IntervalMs: 3, Packets: 2})
	mb := buf.MultiBuffer{buf.New(), buf.New(), buf.New(), buf.New()}
	start := time.Now()
	if err := vision.writeFrames(mb, 2); err != nil {
		t.Fatal(err)
	}
	if len(out.writes) != 3 || out.writes[0] != 1 || out.writes[1] != 1 || out.writes[2] != 2 || time.Since(start) < 3*time.Millisecond {
		t.Fatalf("unexpected write batches or pacing: %v", out.writes)
	}
}

func TestVisionSeedDelayHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := new(seedFrameWriter)
	vision := NewVisionWriter(out, NewTrafficState(nil), true, ctx, nil, nil, nil)
	vision.SetVisionSeed(VisionSeedConfig{DelayMinMs: 20, DelayMaxMs: 20, Packets: 1})
	err := vision.writeFrames(buf.MultiBuffer{buf.New()}, 1)
	if !errors.Is(err, context.Canceled) || len(out.writes) != 0 {
		t.Fatalf("got writes=%v err=%v, want canceled before writing", out.writes, err)
	}
}

type capturedFramesWriter struct {
	frames [][]byte
}

func (w *capturedFramesWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	for _, b := range mb {
		cp := append([]byte(nil), b.Bytes()...)
		w.frames = append(w.frames, cp)
	}
	buf.ReleaseMulti(mb)
	return nil
}

func TestVisionSchemePrefaceAndSplitAndDirectStop(t *testing.T) {
	out := new(capturedFramesWriter)
	state := NewTrafficState(make([]byte, 16))
	vision := NewVisionWriter(out, state, false, context.Background(), nil, nil, nil)
	vision.SetVisionSeed(VisionSeedConfig{
		RegularMax: 0,
		LongMax:    0,
		Scheme: []string{
			"stop=4",
			"0=70-70",
			"1=200-200,300-300,c,90-90",
			"2=150-150,99-99",
		},
	})

	// Preface emits a pure-padding frame with UUID header (21B) + 49B padding = 70B.
	if err := vision.WritePreface(); err != nil {
		t.Fatal(err)
	}
	if len(out.frames) != 1 || len(out.frames[0]) != 70 {
		t.Fatalf("preface frames = %v, want 1 frame of 70 bytes", len(out.frames))
	}
	cmd := out.frames[0][16]
	contentLen := binary.BigEndian.Uint16(out.frames[0][17:19])
	paddingLen := binary.BigEndian.Uint16(out.frames[0][19:21])
	if cmd != CommandPaddingContinue || contentLen != 0 || paddingLen != 49 {
		t.Fatalf("unexpected preface header cmd=%d content=%d padding=%d", cmd, contentLen, paddingLen)
	}

	// Write 1: 300B ClientHello payload -> split into 195B content (200B total, no UUID anymore) + 105B content padded to 300B; "c" stops before 90-90.
	clientHello := buf.New()
	clientHello.WriteByte(0x16)
	clientHello.WriteByte(0x03)
	clientHello.WriteByte(0x01)
	clientHello.WriteByte(0x01)
	clientHello.WriteByte(0x27)
	clientHello.WriteByte(0x01)
	clientHello.Extend(294)
	if err := vision.WriteMultiBuffer(buf.MultiBuffer{clientHello}); err != nil {
		t.Fatal(err)
	}
	if len(out.frames) != 3 {
		t.Fatalf("expected 3 total frames after write 1, got %d", len(out.frames))
	}
	if len(out.frames[1]) != 200 || len(out.frames[2]) != 300 {
		t.Fatalf("unexpected split frame lens: %d, %d", len(out.frames[1]), len(out.frames[2]))
	}
	if got := binary.BigEndian.Uint16(out.frames[1][1:3]); got != 195 {
		t.Fatalf("frame 1 content=%d want 195", got)
	}
	if got := binary.BigEndian.Uint16(out.frames[2][1:3]); got != 105 {
		t.Fatalf("frame 2 content=%d want 105", got)
	}

	// Simulate TLS 1.3 enabled and Write 2 terminating on an ApplicationData record boundary.
	state.EnableXtls = true
	state.IsTLS = true
	state.IsTLS12orAbove = true
	appData := buf.New()
	appData.Write([]byte{0x17, 0x03, 0x03, 0x00, 0x20})
	appData.Extend(0x20)
	if err := vision.WriteMultiBuffer(buf.MultiBuffer{appData}); err != nil {
		t.Fatal(err)
	}
	// Rule 2 is "150-150,99-99"; terminating on first chunk MUST emit CommandPaddingDirect and NOT emit dummy 99-99.
	if len(out.frames) != 4 {
		t.Fatalf("expected 4 total frames (no dummy after direct), got %d", len(out.frames))
	}
	if out.frames[3][0] != CommandPaddingDirect || len(out.frames[3]) != 150 {
		t.Fatalf("unexpected terminating frame cmd=%d len=%d", out.frames[3][0], len(out.frames[3]))
	}
}

func TestVisionSchemeEmitsTrailingDummyWhenNotTerminated(t *testing.T) {
	out := new(capturedFramesWriter)
	state := NewTrafficState(make([]byte, 16))
	vision := NewVisionWriter(out, state, true, context.Background(), nil, nil, nil)
	vision.SetVisionSeed(VisionSeedConfig{
		Scheme: []string{
			"stop=3",
			"1=200-200,85-85",
		},
	})
	payload := buf.New()
	payload.Extend(80)
	if err := vision.WriteMultiBuffer(buf.MultiBuffer{payload}); err != nil {
		t.Fatal(err)
	}
	if len(out.frames) != 2 {
		t.Fatalf("expected 2 frames (content + dummy), got %d", len(out.frames))
	}
	if len(out.frames[0]) != 200 || len(out.frames[1]) != 85 {
		t.Fatalf("unexpected frame lens: %d, %d", len(out.frames[0]), len(out.frames[1]))
	}
	if cLen := binary.BigEndian.Uint16(out.frames[1][1:3]); cLen != 0 {
		t.Fatalf("trailing frame should be dummy content=0, got %d", cLen)
	}
}
