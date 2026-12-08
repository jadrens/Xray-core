package conf_test

import (
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/infra/conf"
)

func TestSocketConfigTfoMitigationSplitWrite(t *testing.T) {
	t.Run("enabled", func(t *testing.T) {
		var cfg conf.SocketConfig
		raw := []byte(`{"tcpFastOpen": true, "tfo-mitigation-split-write": true}`)
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		built, err := cfg.Build()
		if err != nil {
			t.Fatalf("Build failed: %v", err)
		}
		if built.Tfo != 256 {
			t.Fatalf("Tfo = %d, want 256", built.Tfo)
		}
		if !built.TfoMitigationSplitWrite {
			t.Fatal("TfoMitigationSplitWrite = false, want true")
		}
	})

	t.Run("omitted defaults to false", func(t *testing.T) {
		var cfg conf.SocketConfig
		raw := []byte(`{"tcpFastOpen": true}`)
		if err := json.Unmarshal(raw, &cfg); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
		built, err := cfg.Build()
		if err != nil {
			t.Fatalf("Build failed: %v", err)
		}
		if built.Tfo != 256 {
			t.Fatalf("Tfo = %d, want 256", built.Tfo)
		}
		if built.TfoMitigationSplitWrite {
			t.Fatal("TfoMitigationSplitWrite = true, want false")
		}
	})
}
