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
