package domain

import (
	"testing"
	"time"
)

func TestContinuousKnowledgeValidationSeparatesObservedAndInferred(t *testing.T) {
	now := time.Now().UTC()
	base := InfrastructureRelationship{ServerID: 3, Class: RelationshipObserved, SourceKind: "server", SourceIdentifier: "3", Type: "runs_service", TargetKind: "service", TargetIdentifier: "nginx.service", Producer: "linux_ssh:services", Provenance: "linux_ssh", Evidence: []EvidenceReference{{Kind: "inventory", Reference: "services:nginx.service"}}, ObservedAt: now, State: KnowledgeCurrent}
	base.StableKey = RelationshipStableKey(base.ServerID, base.Class, base.SourceKind, base.SourceIdentifier, base.Type, base.TargetKind, base.TargetIdentifier, base.Producer)
	if err := ValidateInfrastructureRelationship(base); err != nil {
		t.Fatal(err)
	}
	confidence := .8
	expiry := now.Add(time.Hour)
	inferred := base
	inferred.Class = RelationshipInferred
	inferred.Producer = "reasoning:bounded"
	inferred.Confidence = &confidence
	inferred.ExpiresAt = &expiry
	inferred.StableKey = RelationshipStableKey(inferred.ServerID, inferred.Class, inferred.SourceKind, inferred.SourceIdentifier, inferred.Type, inferred.TargetKind, inferred.TargetIdentifier, inferred.Producer)
	if err := ValidateInfrastructureRelationship(inferred); err != nil {
		t.Fatal(err)
	}
	inferred.Confidence = nil
	if err := ValidateInfrastructureRelationship(inferred); err == nil {
		t.Fatal("inferred relationship without confidence accepted")
	}
	base.Confidence = &confidence
	if err := ValidateInfrastructureRelationship(base); err == nil {
		t.Fatal("observed relationship accepted inference confidence")
	}
	base.Confidence = nil
	base.TargetIdentifier = "changed"
	if err := ValidateInfrastructureRelationship(base); err == nil {
		t.Fatal("relationship stable identity mismatch accepted")
	}
	invalid := InfrastructureRelationship{ServerID: 3, Class: RelationshipObserved, SourceKind: "package", SourceIdentifier: "nginx", Type: "runs_service", TargetKind: "service", TargetIdentifier: "nginx.service", Producer: "test", Provenance: "inventory", ObservedAt: now, State: KnowledgeCurrent}
	invalid.StableKey = RelationshipStableKey(invalid.ServerID, invalid.Class, invalid.SourceKind, invalid.SourceIdentifier, invalid.Type, invalid.TargetKind, invalid.TargetIdentifier, invalid.Producer)
	if err := ValidateInfrastructureRelationship(invalid); err == nil {
		t.Fatal("invalid resource/type combination accepted")
	}
	crossServer := InfrastructureRelationship{ServerID: 3, Class: RelationshipInferred, SourceKind: "service", SourceIdentifier: "nginx.service", Type: "hosted_on", TargetKind: "server", TargetIdentifier: "4", Producer: "reasoning:test", Provenance: "reasoning", Evidence: []EvidenceReference{{Kind: "fact", Reference: "fact:1"}}, Confidence: &confidence, ObservedAt: now, ExpiresAt: &expiry, State: KnowledgeCurrent}
	crossServer.StableKey = RelationshipStableKey(crossServer.ServerID, crossServer.Class, crossServer.SourceKind, crossServer.SourceIdentifier, crossServer.Type, crossServer.TargetKind, crossServer.TargetIdentifier, crossServer.Producer)
	if err := ValidateInfrastructureRelationship(crossServer); err == nil {
		t.Fatal("cross-server relationship accepted")
	}
}

func TestDiscoveryScheduleBounds(t *testing.T) {
	now := time.Now().UTC()
	next := now.Add(MinDiscoveryInterval)
	v := DiscoverySchedule{ServerID: 1, Enabled: true, IntervalSeconds: int64(MinDiscoveryInterval / time.Second), NextRunAt: &next, State: "scheduled"}
	if err := ValidateDiscoverySchedule(v); err != nil {
		t.Fatal(err)
	}
	v.IntervalSeconds = 1
	if err := ValidateDiscoverySchedule(v); err == nil {
		t.Fatal("unsafe discovery interval accepted")
	}
}
