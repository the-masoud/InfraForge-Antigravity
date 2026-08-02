package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/store"
	"github.com/infraforge/infraforge/internal/vault"
)

func policyTestStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("p", 32))
	credentialVault, err := vault.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	repository, err := store.Open(context.Background(), dir, credentialVault)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = repository.Close() })
	return repository
}

func TestMutationDenyByDefaultAndApprovalBinding(t *testing.T) {
	ctx := context.Background()
	repository := policyTestStore(t)
	service := New(repository)
	actor := domain.Actor{
		Type: "user", ID: 1, Username: "requester", MFAVerified: true,
		Permissions: map[string]bool{"operations.write": true},
	}
	operation := Operation{
		Name: "server_run", ServerID: 7, ServerName: "test", Host: "10.20.0.7",
		Executable: "/usr/bin/systemctl", Arguments: []string{"restart", "api"},
		Risk: "change",
	}
	if _, err := service.Evaluate(ctx, actor, operation); !errors.Is(err, ErrDenied) {
		t.Fatalf("mutation was not denied by default: %v", err)
	}
	_, err := repository.CreatePolicy(ctx, domain.Policy{
		Name: "approved service restart", Effect: "allow", ActorScope: "*", ServerScope: "7",
		Operation: "server_run", Executable: "/usr/bin/systemctl",
		ArgumentPattern: `^restart\x00[a-z]+$`, TargetCIDRs: "10.20.0.0/24",
		Risk: "change", ApprovalRequired: true, Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	decision, err := service.Evaluate(ctx, actor, operation)
	if err != nil || !decision.ApprovalRequired {
		t.Fatalf("unexpected decision: %+v err=%v", decision, err)
	}
	approval, err := service.RequestApproval(ctx, actor, operation, "planned restart", 1, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Authorize(ctx, actor, Operation{
		Name: operation.Name, ServerID: operation.ServerID, ServerName: operation.ServerName,
		Host: operation.Host, Executable: operation.Executable,
		Arguments: []string{"restart", "different"}, Risk: operation.Risk,
	}, approval.ID); err == nil {
		t.Fatal("approval accepted a mutated payload")
	}
}

func TestApprovalSeparationOfDuty(t *testing.T) {
	ctx := context.Background()
	repository := policyTestStore(t)
	if _, err := repository.CreateUser(ctx, "requester", "", "hash", "operator", true); err != nil {
		t.Fatal(err)
	}
	approverUser, err := repository.CreateUser(ctx, "approver", "", "hash", "administrator", true)
	if err != nil {
		t.Fatal(err)
	}
	requester := domain.Actor{Type: "user", ID: 1, MFAVerified: true}
	approval, err := repository.CreateApproval(ctx, requester, "server_run", "7",
		strings.Repeat("a", 64), []byte(`{"safe":true}`), "change", "test", 1, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.DecideApproval(ctx, approval.ID, requester, "approve", "self"); err == nil {
		t.Fatal("requester approved their own operation")
	}
	approver := domain.Actor{
		Type: "user", ID: approverUser.ID, MFAVerified: true,
		Permissions: map[string]bool{"operations.approve": true},
	}
	approved, err := repository.DecideApproval(ctx, approval.ID, approver, "approve", "reviewed")
	if err != nil || approved.Status != "approved" {
		t.Fatalf("independent approval failed: %+v err=%v", approved, err)
	}
}

func TestPathBoundary(t *testing.T) {
	if !pathWithin("/etc/infraforge/config.toml", "/etc/infraforge") {
		t.Fatal("valid child path was denied")
	}
	if pathWithin("/etc/infraforge-evil/config.toml", "/etc/infraforge") {
		t.Fatal("prefix sibling bypassed path boundary")
	}
}
