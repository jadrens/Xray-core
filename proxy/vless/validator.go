package vless

import (
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"strings"
	"sync"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
)

type Validator interface {
	Get(id uuid.UUID) *protocol.MemoryUser
	Add(u *protocol.MemoryUser) error
	Del(email string) error
	GetByEmail(email string) *protocol.MemoryUser
	GetAll() []*protocol.MemoryUser
	GetCount() int64
}

func ProcessUUID(id [16]byte) [16]byte {
	id[6] = 0
	id[7] = 0
	return id
}

// DeriveUserShortID derives a 16-bit ECH-Splice routing ID from a normalized VLESS UUID.
func DeriveUserShortID(id [16]byte) uint16 {
	norm := ProcessUUID(id)
	var msg [32]byte
	copy(msg[:16], "xray-ech-uid-v4:")
	copy(msg[16:32], norm[:])
	h := sha256.Sum256(msg[:])
	return binary.BigEndian.Uint16(h[:2])
}

// MemoryValidator stores valid VLESS users.
type MemoryValidator struct {
	// Considering email's usage here, map + sync.Mutex/RWMutex may have better performance.
	email          sync.Map
	users          sync.Map
	shortUsers     sync.Map
	shortMu        sync.Mutex
	shortBuckets   map[uint16][]*protocol.MemoryUser
	normBuckets    map[[16]byte][]*protocol.MemoryUser
	strictShortIDs bool
}

func removeUserFromSlice(entries []*protocol.MemoryUser, target *protocol.MemoryUser) []*protocol.MemoryUser {
	out := entries[:0]
	for _, entry := range entries {
		if entry != target {
			out = append(out, entry)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// Add a VLESS user, Email must be empty or unique.
// When strict short-ID enforcement is enabled (for ECH-Splice), 16-bit short ID collisions across distinct UUIDs are rejected.
func (v *MemoryValidator) Add(u *protocol.MemoryUser) error {
	normID := ProcessUUID(u.Account.(*MemoryAccount).ID.UUID())
	shortID := DeriveUserShortID(normID)
	emailKey := strings.ToLower(u.Email)

	v.shortMu.Lock()
	defer v.shortMu.Unlock()

	if u.Email != "" {
		if _, loaded := v.email.Load(emailKey); loaded {
			return errors.New("User ", u.Email, " already exists.")
		}
	}

	if v.strictShortIDs {
		for _, existing := range v.shortBuckets[shortID] {
			existingNorm := ProcessUUID(existing.Account.(*MemoryAccount).ID.UUID())
			if existingNorm != normID {
				return errors.New("VLESS user short ID collision detected for ", u.Account.(*MemoryAccount).ID.String(), " (shortID=", shortID, ")")
			}
		}
	}

	if v.shortBuckets == nil {
		v.shortBuckets = make(map[uint16][]*protocol.MemoryUser)
	}
	if v.normBuckets == nil {
		v.normBuckets = make(map[[16]byte][]*protocol.MemoryUser)
	}

	if u.Email != "" {
		v.email.Store(emailKey, u)
	}
	v.shortBuckets[shortID] = append(v.shortBuckets[shortID], u)
	v.normBuckets[normID] = append(v.normBuckets[normID], u)
	v.shortUsers.Store(shortID, u)
	v.users.Store(normID, u)
	return nil
}

// EnableStrictShortIDs rejects startup if any distinct normalized UUIDs currently collide on their 16-bit ECH-Splice short ID,
// and enforces uniqueness for all subsequent Add calls on this validator.
func (v *MemoryValidator) EnableStrictShortIDs() error {
	v.shortMu.Lock()
	defer v.shortMu.Unlock()

	for shortID, entries := range v.shortBuckets {
		seen := make(map[[16]byte]string)
		for _, u := range entries {
			nid := ProcessUUID(u.Account.(*MemoryAccount).ID.UUID())
			if _, ok := seen[nid]; !ok {
				seen[nid] = u.Account.(*MemoryAccount).ID.String()
			}
		}
		if len(seen) > 1 {
			ids := make([]string, 0, len(seen))
			for _, idStr := range seen {
				ids = append(ids, idStr)
			}
			sort.Strings(ids)
			return errors.New("VLESS user short ID collision detected for ECH-Splice (shortID=", shortID, "): ", strings.Join(ids, ", "))
		}
	}
	v.strictShortIDs = true
	return nil
}

// Del a VLESS user with a non-empty Email.
func (v *MemoryValidator) Del(e string) error {
	if e == "" {
		return errors.New("Email must not be empty.")
	}
	le := strings.ToLower(e)

	v.shortMu.Lock()
	defer v.shortMu.Unlock()

	u, _ := v.email.Load(le)
	if u == nil {
		return errors.New("User ", e, " not found.")
	}
	target := u.(*protocol.MemoryUser)
	normID := ProcessUUID(target.Account.(*MemoryAccount).ID.UUID())
	shortID := DeriveUserShortID(normID)

	v.email.Delete(le)

	if remNorm := removeUserFromSlice(v.normBuckets[normID], target); len(remNorm) == 0 {
		delete(v.normBuckets, normID)
		v.users.Delete(normID)
	} else {
		v.normBuckets[normID] = remNorm
		v.users.Store(normID, remNorm[len(remNorm)-1])
	}

	if remShort := removeUserFromSlice(v.shortBuckets[shortID], target); len(remShort) == 0 {
		delete(v.shortBuckets, shortID)
		v.shortUsers.Delete(shortID)
	} else {
		v.shortBuckets[shortID] = remShort
		v.shortUsers.Store(shortID, remShort[len(remShort)-1])
	}
	return nil
}

// Get a VLESS user with UUID, nil if user doesn't exist.
func (v *MemoryValidator) Get(id uuid.UUID) *protocol.MemoryUser {
	u, _ := v.users.Load(ProcessUUID(id))
	if u != nil {
		return u.(*protocol.MemoryUser)
	}
	return nil
}

// GetByShortID returns the VLESS user matching a 16-bit ECH-Splice short ID in O(1), or nil.
func (v *MemoryValidator) GetByShortID(shortID uint16) *protocol.MemoryUser {
	u, _ := v.shortUsers.Load(shortID)
	if u != nil {
		return u.(*protocol.MemoryUser)
	}
	return nil
}

// Get a VLESS user with email, nil if user doesn't exist.
func (v *MemoryValidator) GetByEmail(email string) *protocol.MemoryUser {
	email = strings.ToLower(email)
	u, _ := v.email.Load(email)
	if u != nil {
		return u.(*protocol.MemoryUser)
	}
	return nil
}

// Get all users
func (v *MemoryValidator) GetAll() []*protocol.MemoryUser {
	u := make([]*protocol.MemoryUser, 0, 100)
	v.email.Range(func(key, value interface{}) bool {
		u = append(u, value.(*protocol.MemoryUser))
		return true
	})
	return u
}

// Get users count
func (v *MemoryValidator) GetCount() int64 {
	var c int64 = 0
	v.email.Range(func(key, value interface{}) bool {
		c++
		return true
	})
	return c
}
