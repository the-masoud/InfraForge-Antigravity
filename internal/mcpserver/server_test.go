package mcpserver

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	controlpolicy "github.com/infraforge/infraforge/internal/policy"
	"github.com/infraforge/infraforge/internal/reasoningapp"
	"github.com/infraforge/infraforge/internal/sshx"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fakeRepository struct{}

type phase6FakeRepository struct {
	fakeRepository
	listed bool
}

func (r *phase6FakeRepository) ListLogEvidence(context.Context, int64, int64, int) ([]domain.PersistentLogEvidence, bool, error) {
	r.listed = true
	return nil, false, nil
}

func (fakeRepository) ListServers(context.Context) ([]domain.Server, error) {
	return []domain.Server{{ID: 1, Name: "test", Enabled: true}}, nil
}

func (fakeRepository) GetServer(context.Context, int64) (domain.Server, error) {
	return domain.Server{ID: 1, Name: "test", Enabled: true}, nil
}

func (fakeRepository) GetServerByName(context.Context, string) (domain.ServerSecret, error) {
	return domain.ServerSecret{Server: domain.Server{ID: 1, Name: "test", Enabled: true}}, nil
}

func (fakeRepository) SaveCheck(context.Context, int64, domain.CheckResult) error { return nil }

func (fakeRepository) AddAudit(context.Context, *int64, string, string, string) {}

func (fakeRepository) CreateActionRequest(context.Context, domain.ActionRequest, string, string) error {
	return nil
}

func (fakeRepository) GetActionRequest(context.Context, string) (domain.ActionRequest, string, string, error) {
	return domain.ActionRequest{}, "", "", nil
}

func (fakeRepository) ListActionRequests(context.Context, int64, int) ([]domain.ActionRequest, error) {
	return nil, nil
}

func (fakeRepository) ListIncidents(context.Context, int64, int) ([]domain.Incident, error) {
	return nil, nil
}

func (fakeRepository) GetIncident(context.Context, string) (domain.Incident, error) {
	return domain.Incident{}, nil
}

func (fakeRepository) GetIncidentTimeline(context.Context, string) ([]domain.TimelineEvent, error) {
	return nil, nil
}

func (fakeRepository) GetServerAutonomyMode(context.Context, int64) (domain.AutonomyMode, error) {
	return domain.AutonomyOff, nil
}

func TestReasoningToolRepeatsPermissionCheck(t *testing.T) {
	svc := &service{store: fakeRepository{}, reasoning: &reasoningapp.Service{}}
	ctx := identity.WithActor(context.Background(), domain.Actor{Type: "token", ID: 1, Permissions: map[string]bool{"servers.read": true}})
	if _, _, err := svc.reasonServer(ctx, nil, reasoningInput{Server: "test", Objective: "diagnose"}); !errors.Is(err, controlpolicy.ErrDenied) {
		t.Fatalf("err=%v", err)
	}
}

func TestPhase6MCPReadRepeatsPermissionAndServerScope(t *testing.T) {
	repo := &phase6FakeRepository{}
	svc := &service{store: repo}
	ctx := identity.WithActor(context.Background(), domain.Actor{Type: "token", ID: 1, Permissions: map[string]bool{"knowledge.logs.read": true}, ServerIDs: map[int64]bool{2: true}})
	if _, _, err := svc.logEvidence(ctx, nil, knowledgePageInput{Server: "test"}); !errors.Is(err, controlpolicy.ErrDenied) {
		t.Fatalf("scope err=%v", err)
	}
	if repo.listed {
		t.Fatal("unauthorized MCP read reached store")
	}
}

func TestDisabledServerCannotReachRemoteMCPAuthorization(t *testing.T) {
	service := &service{}
	_, _, err := service.authorizeRemote(
		context.Background(),
		domain.ServerSecret{Server: domain.Server{ID: 7, Name: "disabled", Enabled: false}},
		controlpolicy.Operation{Name: "server_check", Risk: "read"},
		0,
	)
	if !errors.Is(err, controlpolicy.ErrDenied) {
		t.Fatalf("disabled server authorization error = %v, want policy denial", err)
	}
}

func TestToolCatalogAndAnnotations(t *testing.T) {
	ctx := context.Background()
	server := NewForActorWithReasoning(fakeRepository{}, sshx.New(nil), "test", slog.Default(), nil, &reasoningapp.Service{}, domain.Actor{Type: "user", ID: 1, Permissions: map[string]bool{"*": true}, MFAVerified: true})
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1"}, nil)
	clientTransport, serverTransport := mcp.NewInMemoryTransports()

	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSession.Close()
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSession.Close()

	result, err := clientSession.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Tools) != 29 {
		t.Fatalf("got %d tools, want 29", len(result.Tools))
	}
	tools := make(map[string]*mcp.Tool)
	for _, tool := range result.Tools {
		tools[tool.Name] = tool
	}
	for _, name := range []string{
		"servers_list", "server_get", "server_check", "server_exec",
		"server_read_file", "server_list_directory", "server_write_file",
		"server_run", "monitors_list", "monitor_get", "jobs_list", "job_submit",
		"job_status", "job_cancel", "approvals_list", "approval_status",
		"server_reason",
		"server_log_evidence", "server_relationships", "discovery_schedule_get",
		"action_request_propose", "action_status_get", "action_list",
	} {
		if tools[name] == nil {
			t.Errorf("missing tool %q", name)
		}
	}
	if !tools["server_read_file"].Annotations.ReadOnlyHint {
		t.Error("read tool is not marked read-only")
	}
	if tools["server_exec"].Annotations.ReadOnlyHint {
		t.Error("exec tool is incorrectly marked read-only")
	}
	if tools["server_exec"].Annotations.DestructiveHint == nil || !*tools["server_exec"].Annotations.DestructiveHint {
		t.Error("exec tool is not marked destructive")
	}
}

func TestViewerToolVisibilityAndServerSideDenial(t *testing.T) {
	ctx := context.Background()
	viewer := domain.Actor{
		Type: "token", ID: 9,
		Permissions: map[string]bool{
			"servers.read": true, "operations.read": true, "jobs.read": true,
		},
	}
	server := NewForActor(fakeRepository{}, sshx.New(nil), "test", slog.Default(), nil, viewer)
	client := mcp.NewClient(&mcp.Implementation{Name: "viewer", Version: "1"}, nil)
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSession.Close()
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSession.Close()
	result, err := clientSession.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range result.Tools {
		switch tool.Name {
		case "server_exec", "server_run", "server_write_file", "job_submit", "job_cancel":
			t.Fatalf("viewer was shown mutating tool %q", tool.Name)
		}
	}
	if _, err := clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "server_run",
		Arguments: map[string]any{
			"server": "test", "executable": "/bin/true",
		},
	}); err == nil {
		t.Fatal("viewer called a hidden mutating tool")
	}
}

func TestMCPPhase8And9SafeToolsRegistration(t *testing.T) {
	ctx := context.Background()
	admin := domain.Actor{
		Type: "user", ID: 1,
		Permissions: map[string]bool{
			"servers.read": true, "operations.read": true, "actions.read": true,
		},
	}
	server := NewForActor(fakeRepository{}, sshx.New(nil), "test", slog.Default(), nil, admin)
	client := mcp.NewClient(&mcp.Implementation{Name: "admin", Version: "1"}, nil)
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer serverSession.Close()
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clientSession.Close()

	list, err := clientSession.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}

	toolMap := make(map[string]bool)
	for _, tool := range list.Tools {
		toolMap[tool.Name] = true
	}

	expectedTools := []string{
		"action_catalog_list", "action_preview", "incident_list",
		"incident_get", "incident_timeline_get", "autonomy_status_get",
	}

	for _, toolName := range expectedTools {
		if !toolMap[toolName] {
			t.Fatalf("expected MCP tool %s to be registered", toolName)
		}
	}
}
