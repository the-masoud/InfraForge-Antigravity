package domain

import (
	"strings"
	"testing"
	"time"
)

func TestValidateDiscoveryRequest(t *testing.T) {
	now := time.Date(2026, 8, 8, 15, 0, 0, 0, time.UTC)
	valid := DiscoveryRequest{ServerID: 7, Source: DiscoverySourceLinuxSSH,
		Capabilities: []DiscoveryCapability{DiscoveryCapabilitySystemInformation, DiscoveryCapabilityServices},
		RequestedAt:  now}
	if err := ValidateDiscoveryRequest(valid); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*DiscoveryRequest)
	}{
		{"server", func(r *DiscoveryRequest) { r.ServerID = 0 }},
		{"source empty", func(r *DiscoveryRequest) { r.Source = "" }},
		{"source invalid", func(r *DiscoveryRequest) { r.Source = "SSH shell" }},
		{"source oversized", func(r *DiscoveryRequest) { r.Source = DiscoverySource(strings.Repeat("s", MaxDiscoverySourceLength+1)) }},
		{"capabilities empty", func(r *DiscoveryRequest) { r.Capabilities = nil }},
		{"capability invalid", func(r *DiscoveryRequest) { r.Capabilities = []DiscoveryCapability{"system info"} }},
		{"capability duplicate", func(r *DiscoveryRequest) {
			r.Capabilities = []DiscoveryCapability{DiscoveryCapabilityNetwork, DiscoveryCapabilityNetwork}
		}},
		{"requested at", func(r *DiscoveryRequest) { r.RequestedAt = time.Time{} }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			request := valid
			request.Capabilities = append([]DiscoveryCapability(nil), valid.Capabilities...)
			test.mutate(&request)
			if err := ValidateDiscoveryRequest(request); err == nil {
				t.Fatalf("invalid request accepted: %+v", request)
			}
		})
	}
}

func TestValidateDiscoveryResult(t *testing.T) {
	now := time.Date(2026, 8, 8, 15, 0, 0, 0, time.UTC)
	valid := DiscoveryResult{ServerID: 7, Source: DiscoverySourceLocalAgent, CollectedAt: now,
		Facts: []DiscoveredFact{{Category: "system", Name: "os", Value: "Ubuntu 24.04", ValueType: FactValueString}}}
	if err := ValidateDiscoveryResult(valid); err != nil {
		t.Fatal(err)
	}

	invalidFact := valid
	invalidFact.Facts = []DiscoveredFact{{Category: "system", Name: "os", Value: "", ValueType: FactValueString}}
	if err := ValidateDiscoveryResult(invalidFact); err == nil {
		t.Fatal("invalid discovered fact accepted")
	}
	invalidSource := valid
	invalidSource.Source = ""
	if err := ValidateDiscoveryResult(invalidSource); err == nil {
		t.Fatal("result without a source accepted")
	}
	invalidTime := valid
	invalidTime.CollectedAt = time.Time{}
	if err := ValidateDiscoveryResult(invalidTime); err == nil {
		t.Fatal("result without a collection time accepted")
	}
}
