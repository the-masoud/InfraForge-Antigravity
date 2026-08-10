package discoveryapp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/discovery/linux/sshtransport"
	"github.com/infraforge/infraforge/internal/discovery/linuxrun"
	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/inventory"
	"github.com/infraforge/infraforge/internal/knowledge"
	"github.com/infraforge/infraforge/internal/logintelligence"
	"github.com/infraforge/infraforge/internal/sshx"
	"github.com/infraforge/infraforge/internal/store"
	"github.com/infraforge/infraforge/internal/vault"
)

func testRepository(t *testing.T) (*store.Store, domain.Server) {
	t.Helper()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("d", 32))
	dir := t.TempDir()
	v, err := vault.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := store.Open(context.Background(), dir, v)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.Close() })
	enabled := true
	server, err := repository.CreateServer(context.Background(), domain.ServerInput{Name: "discovery-target", Host: "192.0.2.10", Port: 22, Username: "infra", AuthType: domain.AuthPassword, Password: "never-exposed", Enabled: &enabled})
	if err != nil {
		t.Fatal(err)
	}
	if err := repository.PinHostKey(context.Background(), server.ID, "SHA256:trusted"); err != nil {
		t.Fatal(err)
	}
	server, err = repository.GetServer(context.Background(), server.ID)
	if err != nil {
		t.Fatal(err)
	}
	return repository, server
}

func snapshot(t *testing.T, serverID int64, scope domain.DiscoveryCapability, at time.Time, state domain.DiscoveryCapabilityState, values map[string]map[string]string) inventory.Snapshot {
	t.Helper()
	producer, _ := inventory.NewProducer(domain.DiscoverySourceLinuxSSH)
	var items []inventory.Item
	for identity, attributes := range values {
		var attrs []inventory.Attribute
		for name, value := range attributes {
			attrs = append(attrs, inventory.Attribute{Name: name, Value: value})
		}
		item, err := inventory.NewItem(identity, attrs)
		if err != nil {
			t.Fatal(err)
		}
		items = append(items, item)
	}
	value, err := inventory.NewSnapshot(serverID, scope, producer, at, state, items)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func discoveryResult(t *testing.T, serverID int64, at time.Time, servicesState domain.DiscoveryCapabilityState, services, packages map[string]map[string]string) linuxrun.Result {
	t.Helper()
	facts := []domain.DiscoveredFact{{Category: "system", Name: "os_name", Value: "Ubuntu", ValueType: domain.FactValueString}, {Category: "hardware", Name: "online_logical_cpu_count", Value: "4", ValueType: domain.FactValueNumber}}
	return linuxrun.Result{ServerID: serverID, Source: domain.DiscoverySourceLinuxSSH, System: domain.DiscoveryResult{ServerID: serverID, Source: domain.DiscoverySourceLinuxSSH, CollectedAt: at, Facts: facts, CapabilityResults: []domain.DiscoveryCapabilityResult{{Capability: domain.DiscoveryCapabilitySystemInformation, State: domain.DiscoveryStateAvailable}, {Capability: domain.DiscoveryCapabilityHardwareInformation, State: domain.DiscoveryStateAvailable}}}, Services: snapshot(t, serverID, domain.DiscoveryCapabilityServices, at, servicesState, services), Packages: snapshot(t, serverID, domain.DiscoveryCapabilityInstalledPackages, at, domain.DiscoveryStateAvailable, packages)}
}

func TestVerticalDiscoveryPersistsFactsAndAuthoritativeInventories(t *testing.T) {
	repository, server := testRepository(t)
	now := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	service, _ := New(repository, sshx.New(repository), func() time.Time { now = now.Add(time.Second); return now })
	service.run = func(_ context.Context, target sshtransport.Target, credential sshtransport.Credential) (linuxrun.Result, error) {
		if target.ServerID != server.ID || target.HostFingerprint != "SHA256:trusted" || credential.Secret != "never-exposed" {
			t.Fatal("stored target/credential was not resolved")
		}
		return discoveryResult(t, server.ID, now, domain.DiscoveryStateAvailable, map[string]map[string]string{"a.service": {"unit_file_state": "enabled"}, "b.service": {"unit_file_state": "disabled"}, "c.service": {"unit_file_state": "static"}}, map[string]map[string]string{"p1:amd64": {"package_name": "p1", "architecture": "amd64", "version": "1"}, "p2:amd64": {"package_name": "p2", "architecture": "amd64", "version": "1"}}), nil
	}
	result, err := service.DiscoverServer(context.Background(), server.ID, nil)
	if err != nil || result.Run.OverallOutcome != "success" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	intel, err := repository.ServerIntelligence(context.Background(), server.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intel.Facts) != 2 || len(intel.Services) != 3 || len(intel.Packages) != 2 || len(intel.Relationships) != 5 || intel.LatestRun == nil {
		t.Fatalf("intelligence=%+v", intel)
	}
}

func TestPartialDiscoveryPreservesFailedScopeAndReconcilesIndependentScope(t *testing.T) {
	repository, server := testRepository(t)
	at := time.Date(2026, 8, 9, 12, 0, 0, 0, time.UTC)
	producer, _ := inventory.NewProducer(domain.DiscoverySourceLinuxSSH)
	baselineServices := snapshot(t, server.ID, domain.DiscoveryCapabilityServices, at, domain.DiscoveryStateAvailable, map[string]map[string]string{"a.service": {"unit_file_state": "enabled"}, "b.service": {"unit_file_state": "disabled"}, "c.service": {"unit_file_state": "static"}})
	baselinePackages := snapshot(t, server.ID, domain.DiscoveryCapabilityInstalledPackages, at, domain.DiscoveryStateAvailable, map[string]map[string]string{"p1:amd64": {"package_name": "p1", "architecture": "amd64", "version": "1"}, "p2:amd64": {"package_name": "p2", "architecture": "amd64", "version": "1"}})
	_ = producer
	if _, err := repository.ApplyInventory(context.Background(), baselineServices); err != nil {
		t.Fatal(err)
	}
	if _, err := repository.ApplyInventory(context.Background(), baselinePackages); err != nil {
		t.Fatal(err)
	}
	now := at.Add(time.Minute)
	service, _ := New(repository, sshx.New(repository), func() time.Time { return now })
	service.run = func(context.Context, sshtransport.Target, sshtransport.Credential) (linuxrun.Result, error) {
		return discoveryResult(t, server.ID, now, domain.DiscoveryStateFailed, nil, map[string]map[string]string{"p1:amd64": {"package_name": "p1", "architecture": "amd64", "version": "2"}, "p3:amd64": {"package_name": "p3", "architecture": "amd64", "version": "1"}}), nil
	}
	result, err := service.DiscoverServer(context.Background(), server.ID, nil)
	if err != nil || result.Run.OverallOutcome != "partial" {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	intel, err := repository.ServerIntelligence(context.Background(), server.ID, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(intel.Services) != 3 || len(intel.Packages) != 2 {
		t.Fatalf("failed scope was removed or package scope not reconciled: services=%v packages=%v", intel.Services, intel.Packages)
	}
	names := map[string]bool{}
	for _, item := range intel.Packages {
		names[item.Identity] = true
	}
	if names["p2:amd64"] || !names["p1:amd64"] || !names["p3:amd64"] {
		t.Fatalf("packages=%v", names)
	}
}

func TestTrustFailurePreservesKnowledgeAndReturnsSafeError(t *testing.T) {
	repository, server := testRepository(t)
	at := time.Now().UTC()
	baseline := snapshot(t, server.ID, domain.DiscoveryCapabilityServices, at, domain.DiscoveryStateAvailable, map[string]map[string]string{"a.service": {"unit_file_state": "enabled"}})
	if _, err := repository.ApplyInventory(context.Background(), baseline); err != nil {
		t.Fatal(err)
	}
	service, _ := New(repository, sshx.New(repository), func() time.Time { return at.Add(time.Minute) })
	service.run = func(context.Context, sshtransport.Target, sshtransport.Credential) (linuxrun.Result, error) {
		return linuxrun.Result{}, errors.New("host mismatch password=never-exposed")
	}
	_, err := service.DiscoverServer(context.Background(), server.ID, nil)
	if err == nil || strings.Contains(err.Error(), "never-exposed") {
		t.Fatalf("unsafe error=%v", err)
	}
	items, _, loadErr := repository.ListInventory(context.Background(), server.ID, domain.DiscoveryCapabilityServices, 0, 10)
	if loadErr != nil || len(items) != 1 {
		t.Fatalf("knowledge changed: items=%v err=%v", items, loadErr)
	}
	run, runErr := repository.LatestDiscoveryRun(context.Background(), server.ID)
	if runErr != nil || run == nil || run.OverallOutcome != "failed" {
		t.Fatalf("run=%+v err=%v", run, runErr)
	}
}

func TestDiscoveryPreventsSameServerOverlap(t *testing.T) {
	repository, server := testRepository(t)
	now := time.Now().UTC()
	service, _ := New(repository, sshx.New(repository), func() time.Time { return now })
	started := make(chan struct{})
	release := make(chan struct{})
	service.run = func(context.Context, sshtransport.Target, sshtransport.Credential) (linuxrun.Result, error) {
		close(started)
		<-release
		return discoveryResult(t, server.ID, now, domain.DiscoveryStateAvailable, nil, nil), nil
	}
	done := make(chan error, 1)
	go func() { _, err := service.DiscoverServer(context.Background(), server.ID, nil); done <- err }()
	<-started
	if _, err := service.DiscoverServer(context.Background(), server.ID, nil); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("overlap err=%v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestPhase6ContinuousKnowledgeIntegration(t *testing.T) {
	repository, server := testRepository(t)
	now := time.Date(2026, 8, 10, 10, 0, 0, 0, time.UTC)
	service, _ := New(repository, sshx.New(repository), func() time.Time { return now })
	service.run = func(context.Context, sshtransport.Target, sshtransport.Credential) (linuxrun.Result, error) {
		return discoveryResult(t, server.ID, now, domain.DiscoveryStateAvailable, map[string]map[string]string{"nginx.service": {"unit_file_state": "enabled"}}, map[string]map[string]string{"nginx:amd64": {"package_name": "nginx", "architecture": "amd64", "version": "1"}}), nil
	}
	if _, err := service.DiscoverServer(context.Background(), server.ID, nil); err != nil {
		t.Fatal(err)
	}
	logs, err := logintelligence.Normalize(server.ID, domain.LogSourceSystem, []domain.JournalEntry{{Timestamp: now, Service: "nginx.service", Priority: "3", Message: "worker failed token=secret-value"}}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range logs {
		if _, err = repository.UpsertLogEvidence(context.Background(), item); err != nil {
			t.Fatal(err)
		}
	}
	ctx, err := knowledge.NewAssembler(repository).ReadApprovedContext(context.Background(), knowledge.ContextRequest{ServerID: server.ID, Sections: []knowledge.ContextSection{knowledge.ContextSectionIdentity, knowledge.ContextSectionFacts, knowledge.ContextSectionLogs, knowledge.ContextSectionRelationships}, AsOf: now})
	if err != nil {
		t.Fatal(err)
	}
	if len(ctx.Logs) != 1 || len(ctx.Relationships) != 2 || len(ctx.Facts) != 2 {
		t.Fatalf("context logs=%d relationships=%d facts=%d", len(ctx.Logs), len(ctx.Relationships), len(ctx.Facts))
	}
	if strings.Contains(ctx.Logs[0].Message, "secret-value") {
		t.Fatal("secret reached approved reasoning context")
	}
}
