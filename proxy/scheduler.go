package proxy

import (
	"math/rand/v2"
	"time"

	"github.com/xtls/xray-core/common/buf"
)

// VisionSeedConfig shapes a bounded prefix of one direction's Vision frames.
// The peer uses the existing Vision framing, so it does not need this profile.
type VisionSeedConfig struct {
	RegularMin, RegularMax uint32
	LongMin, LongMax       uint32
	DelayMinMs, DelayMaxMs uint32
	IntervalMs, Packets    uint32
}

type visionSeed struct {
	VisionSeedConfig
	lastWrite time.Time
	remaining uint32
}

// SetVisionSeed is called before the writer is used.
func (w *VisionWriter) SetVisionSeed(config VisionSeedConfig) {
	w.seed = &visionSeed{VisionSeedConfig: config, remaining: config.Packets}
}

func randomBetween(minimum, maximum uint32) uint32 {
	if maximum <= minimum {
		return minimum
	}
	return minimum + rand.Uint32N(maximum-minimum+1)
}

func (w *VisionWriter) pad(b *buf.Buffer, cmd byte, long bool, shaped *int) *buf.Buffer {
	seed := w.seed
	if seed == nil || seed.remaining == 0 {
		return XtlsPadding(b, cmd, &w.writeOnceUserUUID, long, w.ctx, w.testseed)
	}
	size := int32(0)
	if b != nil {
		size = b.Len()
	}
	low, high := seed.RegularMin, seed.RegularMax
	if long {
		low, high = seed.LongMin, seed.LongMax
	}
	// ReshapeMultiBuffer leaves room for the worst-case Vision header.
	padding := min(int32(randomBetween(low, high)), max(0, buf.Size-21-size))
	seed.remaining--
	*shaped += 1
	return writeVisionFrame(b, cmd, &w.writeOnceUserUUID, size, padding, w.ctx)
}

func (w *VisionWriter) writeFrames(mb buf.MultiBuffer, shaped int) error {
	if shaped == 0 || (w.seed.DelayMaxMs == 0 && w.seed.IntervalMs == 0) {
		return w.Writer.WriteMultiBuffer(mb)
	}
	seed := w.seed
	for i := 0; i < shaped; i++ {
		now := time.Now()
		slot := seed.lastWrite.Add(time.Duration(seed.IntervalMs) * time.Millisecond)
		if slot.Before(now) {
			slot = now
		}
		delay := time.Duration(randomBetween(seed.DelayMinMs, seed.DelayMaxMs)) * time.Millisecond
		timer := time.NewTimer(time.Until(slot.Add(delay)))
		select {
		case <-w.ctx.Done():
			timer.Stop()
			buf.ReleaseMulti(mb[i:])
			return w.ctx.Err()
		case <-timer.C:
		}
		if err := w.Writer.WriteMultiBuffer(mb[i : i+1]); err != nil {
			buf.ReleaseMulti(mb[i+1:])
			return err
		}
		if seed.lastWrite.IsZero() {
			// Coalesce the first frame with the VLESS header before pacing subsequent frames.
			if buffered, ok := w.Writer.(*buf.BufferedWriter); ok {
				if err := buffered.SetBuffered(false); err != nil {
					buf.ReleaseMulti(mb[i+1:])
					return err
				}
			}
		}
		seed.lastWrite = time.Now()
	}
	if shaped < len(mb) {
		return w.Writer.WriteMultiBuffer(mb[shaped:])
	}
	return nil
}
