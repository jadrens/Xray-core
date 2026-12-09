package vless

import (
	"encoding/binary"
	"sync"
	"testing"

	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
)

func makeTestMemoryUser(email string, rawUUID [16]byte) *protocol.MemoryUser {
	var id uuid.UUID
	copy(id[:], rawUUID[:])
	return &protocol.MemoryUser{
		Email: email,
		Account: &MemoryAccount{
			ID: protocol.NewID(id),
		},
	}
}

func findCollidingUUID(t *testing.T, base [16]byte) [16]byte {
	t.Helper()
	sid := DeriveUserShortID(base)
	var collide [16]byte
	copy(collide[:], base[:])
	for i := uint32(1); i < 500000; i++ {
		binary.BigEndian.PutUint32(collide[12:16], i)
		if ProcessUUID(collide) != ProcessUUID(base) && DeriveUserShortID(collide) == sid {
			return collide
		}
	}
	t.Fatal("failed to find short ID collision candidate")
	return collide
}

func TestMemoryValidatorAllowsCollisionWithoutStrictMode(t *testing.T) {
	v := new(MemoryValidator)

	base := [16]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x00, 0x00, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0}
	collide := findCollidingUUID(t, base)
	sid := DeriveUserShortID(base)

	u1 := makeTestMemoryUser("user1@example.com", base)
	u2 := makeTestMemoryUser("user2@example.com", collide)
	if err := v.Add(u1); err != nil {
		t.Fatalf("Add u1 failed: %v", err)
	}
	// Non-ECH-Splice default mode must allow 16-bit short ID collisions cleanly.
	if err := v.Add(u2); err != nil {
		t.Fatalf("expected non-strict MemoryValidator.Add to accept colliding short ID, got: %v", err)
	}
	if v.Get(uuid.UUID(base)) != u1 || v.Get(uuid.UUID(collide)) != u2 {
		t.Fatal("missing user in full-UUID index")
	}

	// Enabling strict mode while colliding users exist must refuse startup.
	if err := v.EnableStrictShortIDs(); err == nil {
		t.Fatal("expected EnableStrictShortIDs to reject colliding users")
	}

	// Removing one colliding user must keep the remaining user indexed by short ID,
	// and allow EnableStrictShortIDs to succeed afterwards.
	if err := v.Del("user1@example.com"); err != nil {
		t.Fatalf("Del u1 failed: %v", err)
	}
	if got := v.GetByShortID(sid); got != u2 {
		t.Fatalf("expected Del u1 to preserve u2 in shortUsers, got %v", got)
	}
	if err := v.EnableStrictShortIDs(); err != nil {
		t.Fatalf("EnableStrictShortIDs failed after resolving collision: %v", err)
	}
}

func TestMemoryValidatorStrictShortIDRejectsRuntimeAdd(t *testing.T) {
	v := new(MemoryValidator)
	if err := v.EnableStrictShortIDs(); err != nil {
		t.Fatalf("EnableStrictShortIDs on empty validator failed: %v", err)
	}

	base := [16]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x00, 0x00, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0}
	u1 := makeTestMemoryUser("user1@example.com", base)
	if err := v.Add(u1); err != nil {
		t.Fatalf("Add u1 failed: %v", err)
	}

	sid1 := DeriveUserShortID(base)
	if got := v.GetByShortID(sid1); got != u1 {
		t.Fatalf("GetByShortID(0x%04x) = %v, want u1", sid1, got)
	}

	collide := findCollidingUUID(t, base)
	uCollide := makeTestMemoryUser("collider@example.com", collide)
	if err := v.Add(uCollide); err == nil {
		t.Fatal("expected strict MemoryValidator.Add to fail fast on 16-bit short ID collision")
	}
	// Failed collision must not leave stale email or user entries behind.
	if v.GetByEmail("collider@example.com") != nil {
		t.Fatal("collision failure left stale email entry")
	}
	if v.Get(uuid.UUID(collide)) != nil {
		t.Fatal("collision failure left stale users entry")
	}
	if got := v.GetByShortID(sid1); got != u1 {
		t.Fatalf("collision overwrote original u1: %v", got)
	}

	if err := v.Del("user1@example.com"); err != nil {
		t.Fatalf("Del u1 failed: %v", err)
	}
	if v.GetByShortID(sid1) != nil {
		t.Fatal("Del did not clear shortUsers index")
	}
}

func TestMemoryValidatorSameNormalizedUUIDDistinctEmails(t *testing.T) {
	v := new(MemoryValidator)

	// Two users whose UUIDs differ only in bytes 6-7 share the same ProcessUUID(normID) and shortID.
	id1 := [16]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x11, 0x22, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0}
	id2 := [16]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x33, 0x44, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0}
	sid := DeriveUserShortID(id1)

	u1 := makeTestMemoryUser("a@example.com", id1)
	u2 := makeTestMemoryUser("b@example.com", id2)
	if err := v.Add(u1); err != nil {
		t.Fatalf("Add u1 failed: %v", err)
	}
	if err := v.Add(u2); err != nil {
		t.Fatalf("Add u2 failed: %v", err)
	}
	if err := v.Del("a@example.com"); err != nil {
		t.Fatalf("Del a@example.com failed: %v", err)
	}
	if got := v.Get(uuid.UUID(id2)); got != u2 {
		t.Fatalf("Del removed remaining user u2 from Get(): got %v", got)
	}
	if got := v.GetByShortID(sid); got != u2 {
		t.Fatalf("Del removed remaining user u2 from GetByShortID(): got %v", got)
	}
	if err := v.EnableStrictShortIDs(); err != nil {
		t.Fatalf("EnableStrictShortIDs failed for single remaining normalized UUID: %v", err)
	}
}

func TestMemoryValidatorConcurrentStrictAddDel(t *testing.T) {
	v := new(MemoryValidator)
	base := [16]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	collide := findCollidingUUID(t, base)

	anchor := makeTestMemoryUser("anchor@example.com", base)
	if err := v.Add(anchor); err != nil {
		t.Fatal(err)
	}
	if err := v.EnableStrictShortIDs(); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				var uid [16]byte
				copy(uid[:], base[:])
				uid[10] = byte(idx)
				uid[11] = byte(i)
				if DeriveUserShortID(uid) != DeriveUserShortID(base) {
					email := string([]byte{'u', byte('a' + idx), byte('a' + (i % 26))}) + "@example.com"
					_ = v.Add(makeTestMemoryUser(email, uid))
					_ = v.Get(uuid.UUID(uid))
					_ = v.GetByShortID(DeriveUserShortID(uid))
					_ = v.Del(email)
				}
				_ = v.Add(makeTestMemoryUser("coll@example.com", collide))
			}
		}(g)
	}
	wg.Wait()

	if v.GetByShortID(DeriveUserShortID(base)) == nil {
		t.Fatal("concurrent Add/Del corrupted existing non-colliding user")
	}
}
