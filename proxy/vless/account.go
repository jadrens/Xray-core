package vless

import (
	"google.golang.org/protobuf/proto"

	"github.com/xtls/xray-core/common/errors"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/uuid"
)

// AsAccount implements protocol.Account.AsAccount().
func (a *Account) AsAccount() (protocol.Account, error) {
	if err := a.VisionSeed.Validate(a.Flow); err != nil {
		return nil, err
	}
	id, err := uuid.ParseString(a.Id)
	if err != nil {
		return nil, errors.New("failed to parse ID").Base(err)
	}
	return &MemoryAccount{
		ID:         protocol.NewID(id),
		Flow:       a.Flow,       // needs parser here?
		Encryption: a.Encryption, // needs parser here?
		XorMode:    a.XorMode,
		Seconds:    a.Seconds,
		Padding:    a.Padding,
		Reverse:    a.Reverse,
		Testpre:    a.Testpre,
		Testseed:   a.Testseed,
		VisionSeed: a.VisionSeed,
	}, nil
}

// MemoryAccount is an in-memory form of VLess account.
type MemoryAccount struct {
	// ID of the account.
	ID *protocol.ID
	// Flow of the account. May be "xtls-rprx-vision".
	Flow string

	Encryption string
	XorMode    uint32
	Seconds    uint32
	Padding    string

	Reverse *Reverse

	Testpre    uint32
	Testseed   []uint32
	VisionSeed *VisionSeedConfig
}

// Equals implements protocol.Account.Equals().
func (a *MemoryAccount) Equals(account protocol.Account) bool {
	vlessAccount, ok := account.(*MemoryAccount)
	if !ok {
		return false
	}
	return a.ID.Equals(vlessAccount.ID)
}

func (a *MemoryAccount) ToProto() proto.Message {
	return &Account{
		Id:         a.ID.String(),
		Flow:       a.Flow,
		Encryption: a.Encryption,
		XorMode:    a.XorMode,
		Seconds:    a.Seconds,
		Padding:    a.Padding,
		Reverse:    a.Reverse,
		Testpre:    a.Testpre,
		Testseed:   a.Testseed,
		VisionSeed: a.VisionSeed,
	}
}

// Validate checks settings before resolving them into a Vision writer.
func (c *VisionSeedConfig) Validate(flow string) error {
	if c == nil {
		return nil
	}
	if flow != XRV && flow != XRV+"-udp443" {
		return errors.New("VLESS visionSeed requires a Vision flow")
	}
	if c.RegularMin > c.RegularMax || c.LongMin > c.LongMax || c.RegularMax > 2048 || c.LongMax > 2048 {
		return errors.New("VLESS visionSeed padding bounds must be ordered and within 0–2048 bytes")
	}
	if c.DelayMinMs > c.DelayMaxMs || c.DelayMaxMs > 100 || c.IntervalMs > 100 {
		return errors.New("VLESS visionSeed delay bounds must be ordered, and delay and interval must be within 0–100ms")
	}
	if c.Packets < 1 || c.Packets > 64 {
		return errors.New("VLESS visionSeed packets must be within 1–64")
	}
	return nil
}
