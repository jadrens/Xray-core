package conf

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/xtls/xray-core/transport/internet/reality"
)

func TestREALITYConfigEnableECHSpliceParsing(t *testing.T) {
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	pubB64 := base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
	privB64 := base64.RawURLEncoding.EncodeToString(priv.Bytes())

	// 1. Client config with kebab-case "enable-ech-splice": true + spliceSecret + serverName.
	rawClient := []byte(`{
		"fingerprint": "chrome",
		"serverName": "cover.example.com",
		"publicKey": "` + pubB64 + `",
		"shortId": "01020304",
		"enable-ech-splice": true,
		"spliceSecret": "client-secret-01234"
	}`)
	var cfgClient REALITYConfig
	if err := json.Unmarshal(rawClient, &cfgClient); err != nil {
		t.Fatal(err)
	}
	pbClient, err := cfgClient.Build()
	if err != nil {
		t.Fatalf("client Build: %v", err)
	}
	rcClient := pbClient.(*reality.Config)
	if !rcClient.EnableEchSplice || rcClient.SpliceSecret != "client-secret-01234" {
		t.Fatalf("client config mismatch: enable=%v secret=%q", rcClient.EnableEchSplice, rcClient.SpliceSecret)
	}

	// 2. Client config with camelCase alias "enableEchSplice": true.
	rawCamel := []byte(`{
		"fingerprint": "chrome",
		"serverName": "cover.example.com",
		"publicKey": "` + pubB64 + `",
		"enableEchSplice": true,
		"spliceSecret": "camel-secret-01234"
	}`)
	var cfgCamel REALITYConfig
	if err := json.Unmarshal(rawCamel, &cfgCamel); err != nil {
		t.Fatal(err)
	}
	pbCamel, err := cfgCamel.Build()
	if err != nil {
		t.Fatalf("camel Build: %v", err)
	}
	if !pbCamel.(*reality.Config).EnableEchSplice {
		t.Fatal("expected enableEchSplice camelCase alias to enable ECH-Splice")
	}

	// 3. enable-ech-splice: true without valid secret fails on both client & server.
	var cfgMissingSecret REALITYConfig
	_ = json.Unmarshal([]byte(`{
		"fingerprint": "chrome",
		"serverName": "cover.example.com",
		"publicKey": "`+pubB64+`",
		"enable-ech-splice": true
	}`), &cfgMissingSecret)
	if _, err := cfgMissingSecret.Build(); err == nil {
		t.Fatal("expected error when enable-ech-splice=true without spliceSecret")
	}

	// 4. enable-ech-splice: false allows spliceSecret to remain in config while disabling ECH-Splice.
	var cfgServerDisabled REALITYConfig
	_ = json.Unmarshal([]byte(`{
		"target": "cover.example.com:443",
		"serverNames": ["cover.example.com"],
		"privateKey": "`+privB64+`",
		"shortIds": ["01020304"],
		"enable-ech-splice": false,
		"spliceSecret": "server-secret-01234"
	}`), &cfgServerDisabled)
	pbSrvDis, err := cfgServerDisabled.Build()
	if err != nil {
		t.Fatalf("server disabled Build: %v", err)
	}
	if pbSrvDis.(*reality.Config).EnableEchSplice {
		t.Fatal("expected server EnableEchSplice == false when enable-ech-splice is false")
	}
}
