package internet

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

type mockWriteConn struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
	failAt int // 1-indexed Write call to fail; 0 disables failure
	err    error
}

func (m *mockWriteConn) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	callIdx := len(m.writes) + 1
	cp := append([]byte(nil), p...)
	m.writes = append(m.writes, cp)
	if m.failAt == callIdx {
		return 0, m.err
	}
	return len(p), nil
}

func (m *mockWriteConn) Read([]byte) (int, error)         { return 0, nil }
func (m *mockWriteConn) Close() error                     { return nil }
func (m *mockWriteConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (m *mockWriteConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (m *mockWriteConn) SetDeadline(time.Time) error      { return nil }
func (m *mockWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockWriteConn) SetWriteDeadline(time.Time) error { return nil }

func TestTFOSplitWriteFirstSmallWrite(t *testing.T) {
	mc := &mockWriteConn{}
	c := NewTFOSplitWriteConn(mc)

	if c.FirstWriteDone() {
		t.Fatal("expected FirstWriteDone to be false initially")
	}
	if c.RawConn() != mc {
		t.Fatal("RawConn did not return underlying conn")
	}

	payload := bytes.Repeat([]byte("A"), 415)
	n, err := c.Write(payload)
	if err != nil || n != 415 {
		t.Fatalf("first write = (%d, %v), want (415, nil)", n, err)
	}
	if !c.FirstWriteDone() {
		t.Fatal("expected FirstWriteDone to be true after first write")
	}
	if len(mc.writes) != 2 || len(mc.writes[0]) != 207 || len(mc.writes[1]) != 208 {
		t.Fatalf("unexpected write splits: counts=%v", []int{len(mc.writes[0]), len(mc.writes[1])})
	}
	if !bytes.Equal(append(mc.writes[0], mc.writes[1]...), payload) {
		t.Fatal("reassembled split payload mismatch")
	}

	second := bytes.Repeat([]byte("B"), 200)
	if n, err := c.Write(second); err != nil || n != 200 {
		t.Fatalf("second write = (%d, %v), want (200, nil)", n, err)
	}
	third := bytes.Repeat([]byte("C"), 500)
	if n, err := c.Write(third); err != nil || n != 500 {
		t.Fatalf("third write = (%d, %v), want (500, nil)", n, err)
	}
	if len(mc.writes) != 4 || len(mc.writes[2]) != 200 || len(mc.writes[3]) != 500 {
		t.Fatalf("subsequent writes should not split, got %d writes", len(mc.writes))
	}
}

func TestTFOSplitWriteZeroByteDoesNotConsume(t *testing.T) {
	mc := &mockWriteConn{}
	c := NewTFOSplitWriteConn(mc)

	if n, err := c.Write(nil); err != nil || n != 0 {
		t.Fatalf("zero write = (%d, %v), want (0, nil)", n, err)
	}
	if c.FirstWriteDone() {
		t.Fatal("zero-byte write should not consume firstWriteDone")
	}

	payload := bytes.Repeat([]byte("Z"), 415)
	if n, err := c.Write(payload); err != nil || n != 415 {
		t.Fatalf("first non-empty write = (%d, %v), want (415, nil)", n, err)
	}
	if len(mc.writes) != 3 || len(mc.writes[0]) != 0 || len(mc.writes[1]) != 207 || len(mc.writes[2]) != 208 {
		t.Fatalf("expected [0, 207, 208], got %v", len(mc.writes))
	}
}

func TestTFOSplitWriteLargeAndTinyNoSplit(t *testing.T) {
	t.Run("large 1655B", func(t *testing.T) {
		mc := &mockWriteConn{}
		c := NewTFOSplitWriteConn(mc)
		p := bytes.Repeat([]byte("L"), 1655)
		if n, err := c.Write(p); err != nil || n != 1655 {
			t.Fatalf("large write = (%d, %v)", n, err)
		}
		if len(mc.writes) != 1 || len(mc.writes[0]) != 1655 {
			t.Fatalf("large write should not split, got %d writes", len(mc.writes))
		}
		if !c.FirstWriteDone() {
			t.Fatal("large first write should mark firstWriteDone")
		}
		// Next small write after a large first write must also NOT split.
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		if len(mc.writes) != 2 || len(mc.writes[1]) != 5 {
			t.Fatalf("subsequent small write after large first write must not split")
		}
	})

	t.Run("tiny 1B", func(t *testing.T) {
		mc := &mockWriteConn{}
		c := NewTFOSplitWriteConn(mc)
		if n, err := c.Write([]byte("X")); err != nil || n != 1 {
			t.Fatalf("1B write = (%d, %v)", n, err)
		}
		if len(mc.writes) != 1 || len(mc.writes[0]) != 1 {
			t.Fatalf("1B write should not split")
		}
		if !c.FirstWriteDone() {
			t.Fatal("1B first write should mark firstWriteDone")
		}
	})

	t.Run("boundary 1460B splits", func(t *testing.T) {
		mc := &mockWriteConn{}
		c := NewTFOSplitWriteConn(mc)
		p := bytes.Repeat([]byte("M"), 1460)
		if n, err := c.Write(p); err != nil || n != 1460 {
			t.Fatalf("1460B write = (%d, %v)", n, err)
		}
		if len(mc.writes) != 2 || len(mc.writes[0]) != 730 || len(mc.writes[1]) != 730 {
			t.Fatalf("1460B write should split 730+730, got %d writes", len(mc.writes))
		}
	})
}

func TestTFOSplitWriteFirstHalfError(t *testing.T) {
	wantErr := errors.New("boom")
	mc := &mockWriteConn{failAt: 1, err: wantErr}
	c := NewTFOSplitWriteConn(mc)

	n, err := c.Write(bytes.Repeat([]byte("E"), 100))
	if !errors.Is(err, wantErr) || n != 0 {
		t.Fatalf("got (%d, %v), want (0, %v)", n, err, wantErr)
	}
	if len(mc.writes) != 1 {
		t.Fatalf("second half must not be called on first half error; got %d writes", len(mc.writes))
	}
}

func TestTFOSplitWriteRace(t *testing.T) {
	mc := &mockWriteConn{}
	c := NewTFOSplitWriteConn(mc)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = c.Write([]byte("concurrent-payload"))
			_ = c.FirstWriteDone()
		}()
	}
	wg.Wait()
}
