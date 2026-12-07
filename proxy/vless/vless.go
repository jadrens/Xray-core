// Package vless contains the implementation of VLess protocol and transportation.
//
// VLess contains both inbound and outbound connections. VLess inbound is usually used on servers
// together with 'freedom' to talk to final destination, while VLess outbound is usually used on
// clients with 'socks' for proxying.
package vless

import (
	"bytes"
	"net"
	"reflect"
	"sync"
	"unsafe"
)

const (
	None = "none"
	XRV  = "xtls-rprx-vision"
)

type tlsBufferFieldMeta struct {
	valid          bool
	inputIndex     []int
	rawInputIndex  []int
	inputOffset    uintptr
	rawInputOffset uintptr
	rawInputIsPtr  bool
}

var tlsBufferFieldCache sync.Map // reflect.Type -> tlsBufferFieldMeta

func loadTLSBufferMeta(t reflect.Type) tlsBufferFieldMeta {
	if v, ok := tlsBufferFieldCache.Load(t); ok {
		return v.(tlsBufferFieldMeta)
	}
	elem := t.Elem()
	fInput, ok1 := elem.FieldByName("input")
	fRaw, ok2 := elem.FieldByName("rawInput")
	var meta tlsBufferFieldMeta
	if ok1 && ok2 && fInput.Type == reflect.TypeOf(bytes.Reader{}) {
		meta.inputIndex = fInput.Index
		meta.rawInputIndex = fRaw.Index
		meta.rawInputIsPtr = fRaw.Type.Kind() == reflect.Pointer
		if len(fInput.Index) == 1 && len(fRaw.Index) == 1 &&
			((meta.rawInputIsPtr && fRaw.Type == reflect.TypeOf((*bytes.Buffer)(nil))) ||
				(!meta.rawInputIsPtr && fRaw.Type == reflect.TypeOf(bytes.Buffer{}))) {
			meta.inputOffset = fInput.Offset
			meta.rawInputOffset = fRaw.Offset
			meta.valid = true
		}
	}
	actual, _ := tlsBufferFieldCache.LoadOrStore(t, meta)
	return actual.(tlsBufferFieldMeta)
}

// Old TLS lib holds bytes.Buffer, but new TLS lib holds *bytes.Buffer
// Since Xray has 3 TLS libraries (std, utls, REALITY server)
// we detect the type of rawInput and return the appropriate pointer
func AccessTLSBuffers(conn net.Conn) (*bytes.Reader, **bytes.Buffer) {
	v := reflect.ValueOf(conn)
	t := v.Type()
	meta := loadTLSBufferMeta(t)
	if meta.valid && v.Kind() == reflect.Pointer {
		base := unsafe.Pointer(v.Pointer())
		input := (*bytes.Reader)(unsafe.Add(base, meta.inputOffset))
		if meta.rawInputIsPtr {
			return input, (**bytes.Buffer)(unsafe.Add(base, meta.rawInputOffset))
		}
		raw := (*bytes.Buffer)(unsafe.Add(base, meta.rawInputOffset))
		return input, &raw
	}
	elem := v.Elem()
	input := (*bytes.Reader)(unsafe.Pointer(elem.FieldByIndex(meta.inputIndex).UnsafeAddr()))
	rawField := elem.FieldByIndex(meta.rawInputIndex)
	if meta.rawInputIsPtr {
		return input, (**bytes.Buffer)(unsafe.Pointer(rawField.UnsafeAddr()))
	}
	raw := (*bytes.Buffer)(unsafe.Pointer(rawField.UnsafeAddr()))
	return input, &raw
}
