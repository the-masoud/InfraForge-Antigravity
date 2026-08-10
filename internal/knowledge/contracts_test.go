package knowledge

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
)

func TestValidateContextRequest(t *testing.T) {
	now := time.Date(2026, 8, 8, 16, 0, 0, 0, time.UTC)
	valid := ContextRequest{ServerID: 4, Sections: []ContextSection{
		ContextSectionIdentity, ContextSectionFacts, ContextSectionLogs, ContextSectionIncidents,
	}, AsOf: now}
	if err := ValidateContextRequest(valid); err != nil {
		t.Fatal(err)
	}

	for _, test := range []struct {
		name   string
		mutate func(*ContextRequest)
	}{
		{"server", func(r *ContextRequest) { r.ServerID = 0 }},
		{"sections", func(r *ContextRequest) { r.Sections = nil }},
		{"unknown", func(r *ContextRequest) { r.Sections = []ContextSection{"database"} }},
		{"duplicate", func(r *ContextRequest) { r.Sections = []ContextSection{ContextSectionFacts, ContextSectionFacts} }},
		{"as of", func(r *ContextRequest) { r.AsOf = time.Time{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := valid
			request.Sections = append([]ContextSection(nil), valid.Sections...)
			test.mutate(&request)
			if err := ValidateContextRequest(request); err == nil {
				t.Fatalf("invalid context request accepted: %+v", request)
			}
		})
	}
}

func TestValidateConfidence(t *testing.T) {
	valid := 0.75
	if err := ValidateConfidence(&valid); err != nil {
		t.Fatal(err)
	}
	for _, value := range []float64{-0.1, 1.1, math.NaN(), math.Inf(1)} {
		value := value
		if err := ValidateConfidence(&value); err == nil {
			t.Fatalf("invalid confidence %v accepted", value)
		}
	}
}

func TestValidateInfrastructureContextBoundsAndSectionFailures(t *testing.T) {
	now := time.Date(2026, 8, 8, 16, 0, 0, 0, time.UTC)
	value := InfrastructureContext{Server: ServerIdentity{ID: 4, Name: "api"}, AssembledAt: now,
		Relationships: []InfrastructureRelationship{{ID: 1, ServerID: 4, Class: domain.RelationshipObserved, ObservedAt: now, State: domain.KnowledgeCurrent,
			Source: InfrastructureResource{Kind: "service", Identifier: "api"},
			Type:   RelationshipDependsOn, Target: InfrastructureResource{Kind: "database", Identifier: "postgres"}}},
		SectionResults: []ContextSectionResult{{Section: ContextSectionLogs,
			State: ContextSectionUnavailable, Reason: "approved log source unavailable"}}}
	if err := ValidateInfrastructureContext(value); err != nil {
		t.Fatal(err)
	}
	value.Relationships = make([]InfrastructureRelationship, MaxContextRelationships+1)
	if err := ValidateInfrastructureContext(value); err == nil {
		t.Fatal("oversized relationship context accepted")
	}
}

type contractReader struct{}

func (contractReader) ReadApprovedContext(context.Context, ContextRequest) (InfrastructureContext, error) {
	return InfrastructureContext{}, nil
}

var _ ApprovedContextReader = contractReader{}
