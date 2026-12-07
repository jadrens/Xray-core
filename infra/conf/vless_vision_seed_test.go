package conf_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/common/uuid"
	"github.com/xtls/xray-core/infra/conf"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/inbound"
	"github.com/xtls/xray-core/proxy/vless/outbound"
	"google.golang.org/protobuf/proto"
)

func TestVLessVisionSeedJSON(t *testing.T) {
	id := uuid.New()
	userID := id.String()
	defaults := `{"regularMin":4,"regularMax":16,"longMin":24,"longMax":96,"delayMinMs":1,"delayMaxMs":5,"intervalMs":7,"packets":8}`
	override := `{"packets":3}`
	wantDefaults := &vless.VisionSeedConfig{
		RegularMin: 4, RegularMax: 16, LongMin: 24, LongMax: 96,
		DelayMinMs: 1, DelayMaxMs: 5, IntervalMs: 7, Packets: 8,
	}
	wantOverride := &vless.VisionSeedConfig{Packets: 3}
	cases := []struct {
		name    string
		builder conf.Buildable
		input   string
		want    *vless.VisionSeedConfig
	}{
		{
			name:    "inbound default",
			builder: new(conf.VLessInboundConfig),
			input: fmt.Sprintf(`{"flow":"xtls-rprx-vision","decryption":"none","visionSeed":%s,"users":[{"id":%q}]}`,
				defaults, userID),
			want: wantDefaults,
		},
		{
			name:    "inbound user override",
			builder: new(conf.VLessInboundConfig),
			input: fmt.Sprintf(`{"flow":"xtls-rprx-vision","decryption":"none","visionSeed":%s,"users":[{"id":%q,"visionSeed":%s}]}`,
				defaults, userID, override),
			want: wantOverride,
		},
		{
			name:    "outbound simplified",
			builder: new(conf.VLessOutboundConfig),
			input: fmt.Sprintf(`{"address":"127.0.0.1","port":443,"id":%q,"flow":"xtls-rprx-vision","encryption":"none","visionSeed":%s}`,
				userID, defaults),
			want: wantDefaults,
		},
		{
			name:    "outbound vnext user override",
			builder: new(conf.VLessOutboundConfig),
			input: fmt.Sprintf(`{"visionSeed":%s,"vnext":[{"address":"127.0.0.1","port":443,"users":[{"id":%q,"flow":"xtls-rprx-vision","encryption":"none","visionSeed":%s}]}]}`,
				defaults, userID, override),
			want: wantOverride,
		},
		{
			name:    "inbound without visionSeed",
			builder: new(conf.VLessInboundConfig),
			input:   fmt.Sprintf(`{"decryption":"none","users":[{"id":%q}]}`, userID),
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if err := json.Unmarshal([]byte(tt.input), tt.builder); err != nil {
				t.Fatal(err)
			}
			config, err := tt.builder.Build()
			if err != nil {
				t.Fatal(err)
			}
			var typed *serial.TypedMessage
			switch config := config.(type) {
			case *inbound.Config:
				typed = config.Users[0].Account
			case *outbound.Config:
				typed = config.Vnext.User.Account
			default:
				t.Fatalf("unexpected config type %T", config)
			}
			message, err := typed.GetInstance()
			if err != nil {
				t.Fatal(err)
			}
			account := message.(*vless.Account)
			if !proto.Equal(account.VisionSeed, tt.want) {
				t.Fatalf("visionSeed = %v, want %v", account.VisionSeed, tt.want)
			}
			memory, err := account.AsAccount()
			if err != nil {
				t.Fatal(err)
			}
			roundtrip := memory.(*vless.MemoryAccount).ToProto().(*vless.Account)
			if !proto.Equal(roundtrip.VisionSeed, tt.want) {
				t.Fatalf("roundtrip visionSeed = %v, want %v", roundtrip.VisionSeed, tt.want)
			}
		})
	}
}

func TestVLessVisionSeedValidation(t *testing.T) {
	id := uuid.New()
	userID := id.String()
	cases := []struct {
		name string
		flow string
		seed string
	}{
		{"non-Vision flow", "", `{"packets":8}`},
		{"unordered padding", vless.XRV, `{"regularMin":7,"regularMax":3,"packets":8}`},
		{"padding bound", vless.XRV, `{"longMax":2049,"packets":8}`},
		{"unordered delay", vless.XRV, `{"delayMinMs":5,"delayMaxMs":3,"packets":8}`},
		{"delay bound", vless.XRV, `{"delayMaxMs":101,"packets":8}`},
		{"interval bound", vless.XRV, `{"intervalMs":101,"packets":8}`},
		{"packet lower bound", vless.XRV, `{"packets":0}`},
		{"packet upper bound", vless.XRV, `{"packets":65}`},
		{"scheme empty rule", vless.XRV, `{"scheme":["bad"]}`},
		{"scheme small range", vless.XRV, `{"scheme":["1=10-30"]}`},
		{"scheme large range", vless.XRV, `{"scheme":["1=100-4097"]}`},
		{"scheme invalid stop", vless.XRV, `{"scheme":["stop=0","1=50-80"]}`},
		{"scheme packet 0 c", vless.XRV, `{"scheme":["0=c"]}`},
		{"scheme too many items", vless.XRV, `{"scheme":["1=30-40,30-40,30-40,30-40,30-40,30-40,30-40,30-40,30-40"]}`},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			input := fmt.Sprintf(`{"address":"127.0.0.1","port":443,"id":%q,"flow":%q,"encryption":"none","visionSeed":%s}`,
				userID, tt.flow, tt.seed)
			var config conf.VLessOutboundConfig
			if err := json.Unmarshal([]byte(input), &config); err != nil {
				t.Fatal(err)
			}
			if _, err := config.Build(); err == nil || !strings.Contains(err.Error(), "visionSeed") {
				t.Fatalf("expected visionSeed validation error, got %v", err)
			}
		})
	}
}

func TestVLessVisionSchemeJSONRoundtrip(t *testing.T) {
	u := uuid.New()
	id := u.String()
	input := fmt.Sprintf(`{"address":"127.0.0.1","port":443,"id":%q,"flow":"xtls-rprx-vision","encryption":"none","visionSeed":{"scheme":["stop=6","0=70-95","1=180-320,850-1050,c,70-110"]}}`, id)
	var config conf.VLessOutboundConfig
	if err := json.Unmarshal([]byte(input), &config); err != nil {
		t.Fatal(err)
	}
	built, err := config.Build()
	if err != nil {
		t.Fatal(err)
	}
	typed := built.(*outbound.Config).Vnext.User.Account
	msg, err := typed.GetInstance()
	if err != nil {
		t.Fatal(err)
	}
	acct := msg.(*vless.Account)
	if len(acct.VisionSeed.Scheme) != 3 || acct.VisionSeed.Packets != 0 {
		t.Fatalf("unexpected visionSeed: %v", acct.VisionSeed)
	}
	mem, err := acct.AsAccount()
	if err != nil {
		t.Fatal(err)
	}
	rt := mem.(*vless.MemoryAccount).ToProto().(*vless.Account)
	if !proto.Equal(rt.VisionSeed, acct.VisionSeed) {
		t.Fatalf("roundtrip mismatch: %v vs %v", rt.VisionSeed, acct.VisionSeed)
	}
}
