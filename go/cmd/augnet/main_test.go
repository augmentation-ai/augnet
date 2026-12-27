package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/augmentation-ai/augnet/addr"
)

func TestCLIKeygenAndAlias(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := run([]string{"keygen"}, &out, &errBuf); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	var kg map[string]any
	if err := json.Unmarshal(out.Bytes(), &kg); err != nil {
		t.Fatalf("parse keygen JSON: %v", err)
	}
	a, _ := kg["address"].(string)
	if err := addr.ValidateSyntax(a); err != nil {
		t.Fatalf("keygen produced invalid .vpqn address %q: %v", a, err)
	}

	out.Reset()
	if err := run([]string{"alias", "--name", "studio-bot.vpqn", "--ttl", "1h"}, &out, &errBuf); err != nil {
		t.Fatalf("alias: %v", err)
	}
	var rec addr.SignedAliasRecord
	if err := json.Unmarshal(out.Bytes(), &rec); err != nil {
		t.Fatalf("parse alias JSON: %v", err)
	}
	if rec.Alias != "studio-bot.vpqn" {
		t.Fatalf("got alias %q", rec.Alias)
	}
}

func TestCLIVersionAndUsageDiscloseTestnetAndProxy(t *testing.T) {
	var out, errBuf bytes.Buffer
	if err := run([]string{"version"}, &out, &errBuf); err != nil {
		t.Fatalf("version: %v", err)
	}
	got := out.String()
	for _, want := range []string{"v0.1.0-alpha", "Testnet Only", "Pre-External-Audit", "MAINNET_ENABLED=false"} {
		if !strings.Contains(got, want) {
			t.Fatalf("version output %q missing %q", got, want)
		}
	}
	err := run(nil, &out, &errBuf)
	if err == nil || !strings.Contains(err.Error(), "proxy") {
		t.Fatalf("expected bare usage error mentioning proxy, got %v", err)
	}
}
