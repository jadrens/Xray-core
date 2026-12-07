package proxy

import (
	"math/rand/v2"
	"time"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/proxy/vless"
)

// VisionSeedConfig shapes a bounded prefix of one direction's Vision frames.
// The peer uses the existing Vision framing, so it does not need this profile.
type VisionSeedConfig struct {
	RegularMin, RegularMax uint32
	LongMin, LongMax       uint32
	DelayMinMs, DelayMaxMs uint32
	IntervalMs, Packets    uint32
	Scheme                 []string
}

type visionSeed struct {
	VisionSeedConfig
	lastWrite     time.Time
	remaining     uint32
	scheme        *vless.VisionScheme
	stop          uint32
	writeCount    uint32
	prefaceSent   bool
	headerFlushed bool
}

// SetVisionSeed is called before the writer is used.
func (w *VisionWriter) SetVisionSeed(config VisionSeedConfig) {
	parsed, _ := vless.ParseVisionScheme(config.Scheme)
	stop := config.Packets
	if parsed != nil {
		if parsed.HasStop {
			stop = parsed.Stop
		} else if stop == 0 {
			stop = 8
		}
	}
	remaining := config.Packets
	if parsed != nil && remaining == 0 {
		remaining = stop
	}
	w.seed = &visionSeed{
		VisionSeedConfig: config,
		remaining:        remaining,
		scheme:           parsed,
		stop:             stop,
	}
}

func randomBetween(minimum, maximum uint32) uint32 {
	if maximum <= minimum {
		return minimum
	}
	return minimum + rand.Uint32N(maximum-minimum+1)
}

func (w *VisionWriter) makePrefaceFrame() *buf.Buffer {
	seed := w.seed
	if seed == nil || seed.scheme == nil || seed.scheme.Preface == nil || seed.prefaceSent {
		return nil
	}
	seed.prefaceSent = true
	hdrLen := int32(5)
	if w.writeOnceUserUUID != nil {
		hdrLen += int32(len(w.writeOnceUserUUID))
	}
	target := int32(randomBetween(seed.scheme.Preface.Min, seed.scheme.Preface.Max))
	paddingLen := max(int32(0), target-hdrLen)
	return writeVisionFrame(nil, CommandPaddingContinue, &w.writeOnceUserUUID, 0, paddingLen, w.ctx)
}

// WritePreface emits the rule 0 dummy Vision frame (if configured) before downstream dial.
func (w *VisionWriter) WritePreface() error {
	frame := w.makePrefaceFrame()
	if frame == nil {
		return nil
	}
	return w.writeFramesSeparated(buf.MultiBuffer{frame}, 1, true)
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

func (w *VisionWriter) shapeMultiBuffer(mb buf.MultiBuffer, isPadding *bool, switchToDirectCopy *bool, longPadding bool, finalCmd byte) (buf.MultiBuffer, int, bool) {
	seed := w.seed
	if seed == nil || seed.scheme == nil {
		return nil, 0, false
	}

	var out buf.MultiBuffer
	if preface := w.makePrefaceFrame(); preface != nil {
		out = append(out, preface)
	}

	seed.writeCount++
	writeIdx := seed.writeCount
	var rule []vless.VisionSchemeItem
	var hasRule bool
	if writeIdx < seed.stop {
		rule, hasRule = seed.scheme.Rules[writeIdx]
	}

	terminates := finalCmd == CommandPaddingDirect || finalCmd == CommandPaddingEnd
	if !hasRule {
		if len(out) == 0 {
			return nil, 0, false
		}
		mb = ReshapeMultiBuffer(w.ctx, mb)
		seedFrames := len(out)
		for i, b := range mb {
			cmd := byte(CommandPaddingContinue)
			if i == len(mb)-1 && terminates {
				cmd = finalCmd
				*isPadding = false
				if finalCmd == CommandPaddingDirect {
					*switchToDirectCopy = true
				}
			}
			out = append(out, w.pad(b, cmd, longPadding, &seedFrames))
		}
		return out, seedFrames, true
	}

	data := make([]byte, mb.Len())
	mb.Copy(data)
	buf.ReleaseMulti(mb)

	offset := 0
	remaining := len(data)
	contentSplits := 0
	for _, item := range rule {
		if item.CheckMark {
			if remaining == 0 {
				break
			}
			continue
		}
		target := int(randomBetween(item.Min, item.Max))
		hdrLen := 5
		if w.writeOnceUserUUID != nil {
			hdrLen = 21
		}
		maxContent := max(1, target-hdrLen)
		if remaining > maxContent {
			if contentSplits >= vless.MaxContentSplits-1 {
				break
			}
			chunk := buf.New()
			chunk.Write(data[offset : offset+maxContent])
			offset += maxContent
			remaining -= maxContent
			contentSplits++
			frame := writeVisionFrame(chunk, CommandPaddingContinue, &w.writeOnceUserUUID, chunk.Len(), 0, w.ctx)
			out = append(out, frame)
		} else if remaining > 0 {
			chunk := buf.New()
			chunk.Write(data[offset : offset+remaining])
			contentLen := chunk.Len()
			paddingLen := int32(max(0, target-hdrLen-int(contentLen)))
			cmd := byte(CommandPaddingContinue)
			if terminates {
				cmd = finalCmd
				*isPadding = false
				if finalCmd == CommandPaddingDirect {
					*switchToDirectCopy = true
				}
			}
			offset += int(contentLen)
			remaining = 0
			contentSplits++
			frame := writeVisionFrame(chunk, cmd, &w.writeOnceUserUUID, contentLen, paddingLen, w.ctx)
			out = append(out, frame)
			if terminates {
				break
			}
		} else {
			paddingLen := int32(max(0, target-hdrLen))
			frame := writeVisionFrame(nil, CommandPaddingContinue, &w.writeOnceUserUUID, 0, paddingLen, w.ctx)
			out = append(out, frame)
		}
	}

	if remaining > 0 {
		var tail buf.MultiBuffer
		for offset < len(data) {
			n := min(int(buf.Size), len(data)-offset)
			b := buf.New()
			b.Write(data[offset : offset+n])
			tail = append(tail, b)
			offset += n
		}
		tail = ReshapeMultiBuffer(w.ctx, tail)
		dummyCount := 0
		for i, b := range tail {
			cmd := byte(CommandPaddingContinue)
			if i == len(tail)-1 && terminates {
				cmd = finalCmd
				*isPadding = false
				if finalCmd == CommandPaddingDirect {
					*switchToDirectCopy = true
				}
			}
			out = append(out, w.pad(b, cmd, longPadding, &dummyCount))
		}
	}

	return out, len(out), true
}

func (w *VisionWriter) writeFrames(mb buf.MultiBuffer, shaped int) error {
	return w.writeFramesSeparated(mb, shaped, false)
}

func (w *VisionWriter) writeFramesSeparated(mb buf.MultiBuffer, shaped int, separate bool) error {
	if !separate && (shaped == 0 || w.seed == nil || (w.seed.DelayMaxMs == 0 && w.seed.IntervalMs == 0)) {
		return w.Writer.WriteMultiBuffer(mb)
	}
	seed := w.seed
	hasPacing := seed != nil && (seed.DelayMaxMs > 0 || seed.IntervalMs > 0)
	limit := len(mb)
	if !separate {
		limit = min(shaped, len(mb))
	}
	for i := 0; i < limit; i++ {
		if hasPacing && i < shaped {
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
		}
		if err := w.Writer.WriteMultiBuffer(mb[i : i+1]); err != nil {
			buf.ReleaseMulti(mb[i+1:])
			return err
		}
		if seed != nil && !seed.headerFlushed {
			seed.headerFlushed = true
			// Coalesce the first frame with the VLESS header before writing subsequent frames separately.
			if buffered, ok := w.Writer.(*buf.BufferedWriter); ok {
				if err := buffered.SetBuffered(false); err != nil {
					buf.ReleaseMulti(mb[i+1:])
					return err
				}
			}
		}
		if hasPacing && i < shaped {
			seed.lastWrite = time.Now()
		}
	}
	if limit < len(mb) {
		return w.Writer.WriteMultiBuffer(mb[limit:])
	}
	return nil
}
