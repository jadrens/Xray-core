package mux

import (
	"sync"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/session"
)

type MutexWriter struct {
	sync.Mutex
	buf.Writer
}

func (w *MutexWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.Lock()
	defer w.Unlock()
	return w.Writer.WriteMultiBuffer(mb)
}

type Writer struct {
	dest         net.Destination
	writer       buf.Writer
	id           uint16
	followup     bool
	hasError     bool
	transferType protocol.TransferType
	globalID     [8]byte
	inbound      *session.Inbound
}

func NewWriter(id uint16, dest net.Destination, writer buf.Writer, transferType protocol.TransferType, globalID [8]byte, inbound *session.Inbound) *Writer {
	return &Writer{
		id:           id,
		dest:         dest,
		writer:       writer,
		followup:     false,
		transferType: transferType,
		globalID:     globalID,
		inbound:      inbound,
	}
}

func NewResponseWriter(id uint16, writer buf.Writer, transferType protocol.TransferType) *Writer {
	return &Writer{
		id:           id,
		writer:       writer,
		followup:     true,
		transferType: transferType,
	}
}

func (w *Writer) getNextFrameMeta() FrameMetadata {
	meta := FrameMetadata{
		SessionID: w.id,
		Target:    w.dest,
		GlobalID:  w.globalID,
		Inbound:   w.inbound,
	}

	if w.followup {
		meta.SessionStatus = SessionStatusKeep
	} else {
		w.followup = true
		meta.SessionStatus = SessionStatusNew
	}

	return meta
}

func (w *Writer) writeMetaOnly() error {
	meta := w.getNextFrameMeta()
	b := buf.New()
	if err := meta.WriteTo(b); err != nil {
		return err
	}
	return w.writer.WriteMultiBuffer(buf.MultiBuffer{b})
}

func writeMetaWithFrame(writer buf.Writer, meta FrameMetadata, data buf.MultiBuffer) error {
	frame := buf.New()
	if len(data) == 1 {
		frame.UDP = data[0].UDP
	}
	if err := meta.WriteTo(frame); err != nil {
		frame.Release()
		return err
	}
	if _, err := serial.WriteUint16(frame, uint16(data.Len())); err != nil {
		frame.Release()
		return err
	}

	if len(data) == 1 && data[0].Len() <= frame.Available() {
		if _, err := frame.Write(data[0].Bytes()); err != nil {
			frame.Release()
			return err
		}
		data[0].Release()
		data[0] = nil
		frame.UDP = nil
		return writer.WriteMultiBuffer(buf.MultiBuffer{frame})
	}

	mb2 := make(buf.MultiBuffer, 0, len(data)+1)
	mb2 = append(mb2, frame)
	mb2 = append(mb2, data...)
	return writer.WriteMultiBuffer(mb2)
}

func (w *Writer) writeData(mb buf.MultiBuffer) error {
	meta := w.getNextFrameMeta()
	meta.Option.Set(OptionData)

	return writeMetaWithFrame(w.writer, meta, mb)
}

// WriteMultiBuffer implements buf.Writer.
func (w *Writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)

	if mb.IsEmpty() {
		return w.writeMetaOnly()
	}

	if w.transferType == protocol.TransferTypeStream {
		for !mb.IsEmpty() {
			var chunk buf.MultiBuffer
			mb, chunk = buf.SplitSize(mb, 8*1024)
			if err := w.writeData(chunk); err != nil {
				return err
			}
		}
		return nil
	}

	if len(mb) == 1 {
		b := mb[0]
		mb[0] = nil
		return w.writeData(buf.MultiBuffer{b})
	}

	const maxPackedLen = buf.Size - 21
	const maxKeepHdrBytes = 300
	var packed *buf.Buffer
	defer func() {
		if packed != nil {
			packed.Release()
		}
	}()

	for i, b := range mb {
		if b == nil {
			continue
		}
		pktLen := b.Len()
		if !w.followup || pktLen > maxPackedLen-maxKeepHdrBytes {
			if packed != nil && packed.Len() > 0 {
				p := packed
				packed = nil
				if err := w.writer.WriteMultiBuffer(buf.MultiBuffer{p}); err != nil {
					return err
				}
			}
			mb[i] = nil
			if err := w.writeData(buf.MultiBuffer{b}); err != nil {
				return err
			}
			continue
		}
		if packed != nil && packed.Len()+maxKeepHdrBytes+pktLen > maxPackedLen {
			p := packed
			packed = nil
			if err := w.writer.WriteMultiBuffer(buf.MultiBuffer{p}); err != nil {
				return err
			}
		}
		if packed == nil {
			packed = buf.New()
		}
		meta := w.getNextFrameMeta()
		meta.Option.Set(OptionData)
		packed.UDP = b.UDP
		if err := meta.WriteTo(packed); err != nil {
			packed.UDP = nil
			return err
		}
		packed.UDP = nil
		if _, err := serial.WriteUint16(packed, uint16(pktLen)); err != nil {
			return err
		}
		if _, err := packed.Write(b.Bytes()); err != nil {
			return err
		}
		b.Release()
		mb[i] = nil
	}

	if packed != nil && packed.Len() > 0 {
		p := packed
		packed = nil
		return w.writer.WriteMultiBuffer(buf.MultiBuffer{p})
	}
	return nil
}

// Close implements common.Closable.
func (w *Writer) Close() error {
	meta := FrameMetadata{
		SessionID:     w.id,
		SessionStatus: SessionStatusEnd,
	}
	if w.hasError {
		meta.Option.Set(OptionError)
	}

	frame := buf.New()
	common.Must(meta.WriteTo(frame))

	w.writer.WriteMultiBuffer(buf.MultiBuffer{frame})
	return nil
}
