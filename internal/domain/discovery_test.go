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

func TestValidateRawDiscoveryResult(t *testing.T) {
	now := time.Date(2026, 8, 8, 15, 0, 0, 0, time.UTC)
	valid := RawDiscoveryResult{ServerID: 7, Source: DiscoverySourceCloudAPI, CollectedAt: now,
		Observations: []RawDiscoveryObservation{{Capability: DiscoveryCapabilitySystemInformation,
			Format: "application-json", Payload: []byte(`{"os":"linux"}`)}}}
	if err := ValidateRawDiscoveryResult(valid); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*RawDiscoveryResult)
	}{
		{"server", func(r *RawDiscoveryResult) { r.ServerID = 0 }},
		{"source", func(r *RawDiscoveryResult) { r.Source = "" }},
		{"time", func(r *RawDiscoveryResult) { r.CollectedAt = time.Time{} }},
		{"capability", func(r *RawDiscoveryResult) { r.Observations[0].Capability = "bad capability" }},
		{"format", func(r *RawDiscoveryResult) { r.Observations[0].Format = "" }},
		{"payload empty", func(r *RawDiscoveryResult) { r.Observations[0].Payload = nil }},
		{"payload oversized", func(r *RawDiscoveryResult) {
			r.Observations[0].Payload = make([]byte, MaxDiscoveryPayloadBytes+1)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := valid
			result.Observations = append([]RawDiscoveryObservation(nil), valid.Observations...)
			test.mutate(&result)
			if err := ValidateRawDiscoveryResult(result); err == nil {
				t.Fatalf("invalid raw result accepted: %+v", result)
			}
		})
	}
}

func TestDiscoveryResultAggregateBounds(t *testing.T) {
	now := time.Date(2026, 8, 8, 15, 0, 0, 0, time.UTC)
	raw := RawDiscoveryResult{ServerID: 7, Source: DiscoverySourceCloudAPI, CollectedAt: now}
	for range MaxDiscoveryResultBytes/MaxDiscoveryPayloadBytes + 1 {
		raw.Observations = append(raw.Observations, RawDiscoveryObservation{
			Capability: DiscoveryCapabilitySystemInformation, Format: "application-json",
			Payload: make([]byte, MaxDiscoveryPayloadBytes),
		})
	}
	if err := ValidateRawDiscoveryResult(raw); err == nil {
		t.Fatal("aggregate raw discovery payload bound was not enforced")
	}

	result := DiscoveryResult{ServerID: 7, Source: DiscoverySourceCloudAPI, CollectedAt: now,
		Facts: make([]DiscoveredFact, MaxDiscoveredFacts+1)}
	if err := ValidateDiscoveryResult(result); err == nil {
		t.Fatal("discovered fact collection bound was not enforced")
	}
}

func TestDiscoveryCapabilityResultValidation(t *testing.T) {
	valid := []DiscoveryCapabilityResult{{Capability: DiscoveryCapabilitySystemInformation,
		State: DiscoveryStatePartial, Issues: []DiscoveryIssue{{Code: DiscoveryIssueMalformed, Component: "os_release"}}}}
	if err := validateDiscoveryCapabilityResults(valid); err != nil {
		t.Fatal(err)
	}

	tests := [][]DiscoveryCapabilityResult{
		{{Capability: DiscoveryCapabilitySystemInformation, State: "unknown"}},
		{{Capability: DiscoveryCapabilitySystemInformation, State: DiscoveryStateAvailable,
			Issues: []DiscoveryIssue{{Code: DiscoveryIssueMalformed, Component: "os_release"}}}},
		{{Capability: DiscoveryCapabilityServices, State: DiscoveryStateUnsupported}},
		{{Capability: DiscoveryCapabilityServices, State: DiscoveryStateUnsupported,
			Issues: []DiscoveryIssue{{Code: DiscoveryIssueUnsupported, Component: "capability"},
				{Code: DiscoveryIssueUnsupported, Component: "capability"}}}},
		{{Capability: DiscoveryCapabilitySystemInformation, State: DiscoveryStateFailed},
			{Capability: DiscoveryCapabilitySystemInformation, State: DiscoveryStateFailed}},
	}
	for _, results := range tests {
		if err := validateDiscoveryCapabilityResults(results); err == nil {
			t.Fatalf("invalid capability results accepted: %+v", results)
		}
	}
}
