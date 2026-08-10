// Package discoveryapp implements one explicitly invoked stored-server
// discovery workflow. It has no scheduler, background worker, or generic
// remote-command surface.
package discoveryapp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/infraforge/infraforge/internal/discovery/linux/sshtransport"
	"github.com/infraforge/infraforge/internal/discovery/linuxrun"
	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/inventory"
	"github.com/infraforge/infraforge/internal/sshx"
	"github.com/infraforge/infraforge/internal/store"
)

type Repository interface {
	GetServerSecret(context.Context, int64) (domain.ServerSecret, error)
	CreateOrUpdateFact(context.Context, domain.ServerFact) (domain.ServerFact, error)
	ApplyInventory(context.Context, inventory.Snapshot) (inventory.AuthoritativeResult, error)
	CreateDiscoveryRun(context.Context, domain.DiscoveryRun) (domain.DiscoveryRun, error)
	FinishDiscoveryRun(context.Context, domain.DiscoveryRun) error
	ReplaceFindings(context.Context, int64, []domain.InfrastructureFinding) error
}

type Service struct {
	repository Repository
	clock      func() time.Time
	run        func(context.Context, sshtransport.Target, sshtransport.Credential) (linuxrun.Result, error)
	mu         sync.Mutex
	running    map[int64]struct{}
}

type Result struct {
	Run             domain.DiscoveryRun `json:"run"`
	FactsPersisted  int                 `json:"factsPersisted"`
	ServicesAdded   int                 `json:"servicesAdded"`
	ServicesUpdated int                 `json:"servicesUpdated"`
	ServicesRemoved int                 `json:"servicesRemoved"`
	PackagesAdded   int                 `json:"packagesAdded"`
	PackagesUpdated int                 `json:"packagesUpdated"`
	PackagesRemoved int                 `json:"packagesRemoved"`
}

func New(repository Repository, manager *sshx.Manager, clock func() time.Time) (*Service, error) {
	if repository == nil || manager == nil {
		return nil, errors.New("discovery repository and SSH manager are required")
	}
	if clock == nil {
		clock = time.Now
	}
	service := &Service{repository: repository, clock: clock, running: make(map[int64]struct{})}
	service.run = func(ctx context.Context, target sshtransport.Target, credential sshtransport.Credential) (linuxrun.Result, error) {
		connector, err := sshtransport.NewConnector(manager, fixedCredential{credential}, 15*time.Second)
		if err != nil {
			return linuxrun.Result{}, err
		}
		runner, err := linuxrun.New(func(runCtx context.Context, target sshtransport.Target) (linuxrun.ConnectedExecutor, error) {
			return connector.Connect(runCtx, target)
		}, clock)
		if err != nil {
			return linuxrun.Result{}, err
		}
		return runner.Run(ctx, target)
	}
	return service, nil
}

type fixedCredential struct{ value sshtransport.Credential }

func (p fixedCredential) Resolve(context.Context, sshtransport.Target) (sshtransport.Credential, error) {
	return p.value, nil
}

func (s *Service) DiscoverServer(ctx context.Context, serverID int64, networks []netip.Prefix) (Result, error) {
	s.mu.Lock()
	if _, exists := s.running[serverID]; exists {
		s.mu.Unlock()
		return Result{}, store.ErrConflict
	}
	s.running[serverID] = struct{}{}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.running, serverID); s.mu.Unlock() }()
	started := s.clock().UTC()
	run := domain.DiscoveryRun{ServerID: serverID, Source: domain.DiscoverySourceLinuxSSH, StartedAt: started, OverallOutcome: "running", SystemOutcome: domain.DiscoveryStateUnavailable, HardwareOutcome: domain.DiscoveryStateUnavailable, ServicesOutcome: domain.DiscoveryStateUnavailable, PackagesOutcome: domain.DiscoveryStateUnavailable, RuntimeOutcome: "provided_by_observability", LogsOutcome: "provided_by_observability"}
	created, err := s.repository.CreateDiscoveryRun(ctx, run)
	if err != nil {
		return Result{}, err
	}
	run = created
	finishFailure := func(code string, errorValue error) (Result, error) {
		run.FinishedAt = s.clock().UTC()
		run.OverallOutcome = "failed"
		run.FailureCode = code
		_ = s.repository.FinishDiscoveryRun(context.WithoutCancel(ctx), run)
		_ = s.repository.ReplaceFindings(context.WithoutCancel(ctx), serverID, []domain.InfrastructureFinding{{ServerID: serverID, Kind: "discovery_failed", Severity: "warning", Summary: "Infrastructure discovery failed", Explanation: "The verified read-only discovery path did not complete.", Recommendation: "Verify network reachability, credentials, and the pinned SSH host identity.", Evidence: []domain.EvidenceReference{{Kind: "discovery_run", Reference: "latest", Summary: code}}, ObservedAt: run.FinishedAt}})
		return Result{Run: run}, errorValue
	}
	secret, err := s.repository.GetServerSecret(ctx, serverID)
	if err != nil {
		return finishFailure("server_or_credential_unavailable", errors.New("server discovery could not resolve its stored credential"))
	}
	if !secret.Enabled {
		return finishFailure("server_disabled", errors.New("server is disabled"))
	}
	target := sshtransport.Target{ServerID: secret.ID, Address: secret.Host, Port: secret.Port, Username: secret.Username, AuthType: secret.AuthType, HostFingerprint: secret.HostFingerprint, AllowedNetworks: append([]netip.Prefix(nil), networks...)}
	discovered, err := s.run(ctx, target, sshtransport.Credential{Secret: secret.Credential, KeyPassphrase: secret.KeyPassphrase, Certificate: secret.Certificate})
	if err != nil {
		code := classifyFailure(err)
		var mismatch *sshtransport.HostIdentityError
		if errors.As(err, &mismatch) {
			return finishFailure(code, fmt.Errorf("verified Linux discovery failed: %s: presented %s %s; expected %s",
				code, mismatch.Algorithm, mismatch.Presented, mismatch.Expected))
		}
		return finishFailure(code, fmt.Errorf("verified Linux discovery failed: %s", code))
	}
	result := Result{Run: run}
	for _, candidate := range discovered.System.Facts {
		fact := domain.ServerFact{ServerID: serverID, Category: candidate.Category, Name: candidate.Name, Value: candidate.Value, ValueType: candidate.ValueType, Version: candidate.Version, Source: string(discovered.Source), Metadata: candidate.Metadata, CollectedAt: discovered.System.CollectedAt}
		if _, err := s.repository.CreateOrUpdateFact(ctx, fact); err == nil {
			result.FactsPersisted++
		} else if !errors.Is(err, store.ErrStaleServerFact) {
			return finishFailure("fact_persistence_failed", errors.New("discovered fact persistence failed"))
		}
	}
	run.SystemOutcome = capabilityState(discovered.System, domain.DiscoveryCapabilitySystemInformation)
	run.HardwareOutcome = capabilityState(discovered.System, domain.DiscoveryCapabilityHardwareInformation)
	run.ServicesOutcome = discovered.Services.State()
	run.PackagesOutcome = discovered.Packages.State()
	available := 0
	failed := 0
	if discovered.Services.State() == domain.DiscoveryStateAvailable {
		plan, err := s.repository.ApplyInventory(ctx, discovered.Services)
		if err != nil {
			return finishFailure("services_persistence_failed", errors.New("service inventory persistence failed"))
		}
		result.ServicesAdded = len(plan.Added())
		result.ServicesUpdated = len(plan.Updated())
		result.ServicesRemoved = len(plan.Removed())
		if reconciler, ok := s.repository.(interface {
			ReconcileObservedRelationships(context.Context, int64, string, time.Time, bool, []domain.InfrastructureRelationship) error
		}); ok {
			if err := reconciler.ReconcileObservedRelationships(ctx, serverID, "linux_ssh:services", discovered.Services.CollectedAt(), true, relationshipsForSnapshot(discovered.Services)); err != nil {
				return finishFailure("service_relationship_persistence_failed", errors.New("service relationship persistence failed"))
			}
		}
		available++
	} else {
		failed++
	}
	if discovered.Packages.State() == domain.DiscoveryStateAvailable {
		plan, err := s.repository.ApplyInventory(ctx, discovered.Packages)
		if err != nil {
			return finishFailure("packages_persistence_failed", errors.New("package inventory persistence failed"))
		}
		result.PackagesAdded = len(plan.Added())
		result.PackagesUpdated = len(plan.Updated())
		result.PackagesRemoved = len(plan.Removed())
		if reconciler, ok := s.repository.(interface {
			ReconcileObservedRelationships(context.Context, int64, string, time.Time, bool, []domain.InfrastructureRelationship) error
		}); ok {
			if err := reconciler.ReconcileObservedRelationships(ctx, serverID, "linux_ssh:packages", discovered.Packages.CollectedAt(), true, relationshipsForSnapshot(discovered.Packages)); err != nil {
				return finishFailure("package_relationship_persistence_failed", errors.New("package relationship persistence failed"))
			}
		}
		available++
	} else {
		failed++
	}
	if run.SystemOutcome == domain.DiscoveryStateAvailable {
		available++
	} else {
		failed++
	}
	if run.HardwareOutcome == domain.DiscoveryStateAvailable {
		available++
	} else {
		failed++
	}
	run.FinishedAt = s.clock().UTC()
	run.OverallOutcome = "success"
	if failed > 0 && available > 0 {
		run.OverallOutcome = "partial"
	} else if available == 0 {
		run.OverallOutcome = "failed"
	}
	result.Run = run
	if err := s.repository.FinishDiscoveryRun(ctx, run); err != nil {
		return Result{}, err
	}
	findings := make([]domain.InfrastructureFinding, 0, 2)
	if run.OverallOutcome != "success" {
		findings = append(findings, domain.InfrastructureFinding{ServerID: serverID, Kind: "discovery_partial", Severity: "warning", Summary: "Infrastructure knowledge is incomplete", Explanation: "At least one bounded discovery capability was unavailable or failed; its previous authoritative inventory was preserved.", Recommendation: "Review the discovery status and restore read-only access for the failed capability.", Evidence: []domain.EvidenceReference{{Kind: "discovery_run", Reference: "latest", Summary: run.OverallOutcome}}, ObservedAt: run.FinishedAt})
	}
	_ = s.repository.ReplaceFindings(ctx, serverID, findings)
	return result, nil
}

func relationshipsForSnapshot(snapshot inventory.Snapshot) []domain.InfrastructureRelationship {
	typeName, producer := "contains_package", "linux_ssh:packages"
	targetKind := "package"
	if snapshot.Scope() == domain.DiscoveryCapabilityServices {
		typeName, producer, targetKind = "runs_service", "linux_ssh:services", "service"
	}
	result := make([]domain.InfrastructureRelationship, 0, len(snapshot.Items()))
	for _, item := range snapshot.Items() {
		result = append(result, domain.InfrastructureRelationship{ServerID: snapshot.ServerID(), StableKey: domain.RelationshipStableKey(snapshot.ServerID(), domain.RelationshipObserved, "server", fmt.Sprint(snapshot.ServerID()), typeName, targetKind, item.Identity(), producer), Class: domain.RelationshipObserved, SourceKind: "server", SourceIdentifier: fmt.Sprint(snapshot.ServerID()), Type: typeName, TargetKind: targetKind, TargetIdentifier: item.Identity(), Producer: producer, Provenance: string(snapshot.Producer().Source()), Evidence: []domain.EvidenceReference{{Kind: "inventory", Reference: string(snapshot.Scope()) + ":" + item.Identity(), Summary: "authoritative current inventory"}}, ObservedAt: snapshot.CollectedAt(), State: domain.KnowledgeCurrent})
	}
	return result
}

func capabilityState(result domain.DiscoveryResult, capability domain.DiscoveryCapability) domain.DiscoveryCapabilityState {
	for _, item := range result.CapabilityResults {
		if item.Capability == capability {
			return item.State
		}
	}
	return domain.DiscoveryStateUnavailable
}
func classifyFailure(err error) string {
	switch {
	case errors.Is(err, sshtransport.ErrTargetPolicy):
		return "target_policy_rejected"
	case errors.Is(err, sshtransport.ErrHostIdentity):
		return "host_identity_mismatch"
	case errors.Is(err, sshtransport.ErrAuthentication):
		return "authentication_failed"
	case errors.Is(err, sshtransport.ErrConnection):
		return "connection_failed"
	default:
		return "connection_or_transport_failed"
	}
}
