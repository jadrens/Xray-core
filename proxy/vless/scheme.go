package vless

import (
	"strconv"
	"strings"

	"github.com/xtls/xray-core/common/errors"
)

const (
	MaxSeedPaddingBytes = 2048
	MaxSeedDelayMs      = 100
	MaxSeedIntervalMs   = 100
	MinSeedPackets      = 1
	MaxSeedPackets      = 64

	MinSchemeFrameBytes = 21
	MaxSchemeFrameBytes = 4096
	MaxSchemePacketIdx  = 63
	MaxSchemeItems      = 8
	MaxContentSplits    = 4
)

// VisionSchemeItem describes one target frame size range or a "c" checkpoint.
type VisionSchemeItem struct {
	CheckMark bool
	Min       uint32
	Max       uint32
}

// VisionScheme holds parsed per-packet prefix shaping rules.
type VisionScheme struct {
	Stop    uint32
	HasStop bool
	Preface *VisionSchemeItem
	Rules   map[uint32][]VisionSchemeItem
}

func parseSchemeRange(token string) (uint32, uint32, error) {
	minStr, maxStr, ok := strings.Cut(token, "-")
	if !ok || minStr == "" || maxStr == "" {
		return 0, 0, errors.New("VLESS visionSeed scheme: invalid size range " + token)
	}
	minVal, err := strconv.ParseUint(minStr, 10, 32)
	if err != nil {
		return 0, 0, errors.New("VLESS visionSeed scheme: invalid min size").Base(err)
	}
	maxVal, err := strconv.ParseUint(maxStr, 10, 32)
	if err != nil {
		return 0, 0, errors.New("VLESS visionSeed scheme: invalid max size").Base(err)
	}
	if minVal < MinSchemeFrameBytes || maxVal > MaxSchemeFrameBytes || minVal > maxVal {
		return 0, 0, errors.New("VLESS visionSeed scheme: size range must be ordered within 21-4096 bytes")
	}
	return uint32(minVal), uint32(maxVal), nil
}

// ParseVisionScheme parses and validates AnyTLS-style prefix shaping rules.
func ParseVisionScheme(lines []string) (*VisionScheme, error) {
	if len(lines) == 0 {
		return nil, nil
	}
	s := &VisionScheme{
		Rules: make(map[uint32][]VisionSchemeItem),
	}
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		key, val, ok := strings.Cut(line, "=")
		if !ok || key == "" || val == "" {
			return nil, errors.New("VLESS visionSeed scheme: invalid rule syntax")
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if key == "stop" {
			if s.HasStop {
				return nil, errors.New("VLESS visionSeed scheme: duplicate stop rule")
			}
			stopVal, err := strconv.ParseUint(val, 10, 32)
			if err != nil || stopVal < MinSeedPackets || stopVal > MaxSeedPackets {
				return nil, errors.New("VLESS visionSeed scheme: stop must be within 1-64")
			}
			s.Stop = uint32(stopVal)
			s.HasStop = true
			continue
		}
		pktIdx, err := strconv.ParseUint(key, 10, 32)
		if err != nil || strconv.FormatUint(pktIdx, 10) != key || pktIdx > MaxSchemePacketIdx {
			return nil, errors.New("VLESS visionSeed scheme: packet index must be 0-63")
		}
		idx := uint32(pktIdx)
		if idx == 0 {
			if s.Preface != nil {
				return nil, errors.New("VLESS visionSeed scheme: duplicate packet 0 rule")
			}
			if strings.Contains(val, ",") {
				return nil, errors.New("VLESS visionSeed scheme: packet 0 rule must be a single min-max range")
			}
			minVal, maxVal, err := parseSchemeRange(val)
			if err != nil {
				return nil, err
			}
			s.Preface = &VisionSchemeItem{Min: minVal, Max: maxVal}
			continue
		}
		if _, exists := s.Rules[idx]; exists {
			return nil, errors.New("VLESS visionSeed scheme: duplicate packet rule")
		}
		parts := strings.Split(val, ",")
		if len(parts) > MaxSchemeItems {
			return nil, errors.New("VLESS visionSeed scheme: at most 8 items per packet rule")
		}
		items := make([]VisionSchemeItem, 0, len(parts))
		for _, part := range parts {
			item := strings.TrimSpace(part)
			if item == "" {
				return nil, errors.New("VLESS visionSeed scheme: empty item in packet rule")
			}
			if item == "c" {
				items = append(items, VisionSchemeItem{CheckMark: true})
				continue
			}
			minVal, maxVal, err := parseSchemeRange(item)
			if err != nil {
				return nil, err
			}
			items = append(items, VisionSchemeItem{Min: minVal, Max: maxVal})
		}
		s.Rules[idx] = items
	}
	return s, nil
}
