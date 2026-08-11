package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/actions"
	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	controlpolicy "github.com/infraforge/infraforge/internal/policy"
	"github.com/infraforge/infraforge/internal/reasoningapp"
	"github.com/infraforge/infraforge/internal/sshx"
	"github.com/infraforge/infraforge/internal/store"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const instructions = `InfraForge manages authorized Linux servers over SSH. Start with servers_list and server_check. Prefer server_read_file and server_list_directory for inspection. Before updating an existing file, read it and pass its SHA-256 to server_write_file as expected_sha256 to prevent overwriting concurrent changes. server_exec and server_write_file can change remote systems and should receive user approval. Never place secrets in command arguments or file content unless the user explicitly requests it. Credentials are managed only in the InfraForge UI and are never exposed as MCP output.`

type repository interface {
	ListServers(context.Context) ([]domain.Server, error)
	GetServer(context.Context, int64) (domain.Server, error)
	GetServerByName(context.Context, string) (domain.ServerSecret, error)
	SaveCheck(context.Context, int64, domain.CheckResult) error
	AddAudit(context.Context, *int64, string, string, string)
	CreateActionRequest(context.Context, domain.ActionRequest, string, string) error
	GetActionRequest(context.Context, string) (domain.ActionRequest, string, string, error)
	ListActionRequests(context.Context, int64, int) ([]domain.ActionRequest, error)
	ListIncidents(context.Context, int64, int) ([]domain.Incident, error)
	GetIncident(context.Context, string) (domain.Incident, error)
	GetIncidentTimeline(context.Context, string) ([]domain.TimelineEvent, error)
	GetServerAutonomyMode(context.Context, int64) (domain.AutonomyMode, error)
}

type service struct {
	store     repository
	ssh       *sshx.Manager
	policy    *controlpolicy.Service
	reasoning *reasoningapp.Service
}

type serverRefInput struct {
	Server string `json:"server" jsonschema:"Server name as shown by servers_list"`
}

type checkInput struct {
	Server         string `json:"server" jsonschema:"Server name as shown by servers_list"`
	ApproveHostKey bool   `json:"approve_host_key,omitempty" jsonschema:"Explicitly approve and pin a previously unseen SSH host-key fingerprint"`
}

type getServerOutput struct {
	Server domain.Server `json:"server"`
}

type listServersInput struct {
	IncludeDisabled bool `json:"include_disabled,omitempty" jsonschema:"Include disabled servers; defaults to false"`
}

type listServersOutput struct {
	Servers []domain.Server `json:"servers"`
}

type checkOutput struct {
	Server string             `json:"server"`
	Check  domain.CheckResult `json:"check"`
}

type execInput struct {
	Server         string `json:"server" jsonschema:"Server name as shown by servers_list"`
	Command        string `json:"command" jsonschema:"Exact shell command to execute on the remote server"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"Execution timeout from 1 to 300 seconds; defaults to 60"`
	ApprovalID     int64  `json:"approval_id,omitempty" jsonschema:"Approved break-glass request bound to this exact payload"`
	Justification  string `json:"justification" jsonschema:"Required administrator justification"`
}

type execOutput struct {
	Server string             `json:"server"`
	Result sshx.CommandResult `json:"result"`
}

type pathInput struct {
	Server string `json:"server" jsonschema:"Server name as shown by servers_list"`
	Path   string `json:"path" jsonschema:"Absolute path on the remote server"`
}

type readOutput struct {
	Server string          `json:"server"`
	File   sshx.FileResult `json:"file"`
}

type directoryOutput struct {
	Server  string                `json:"server"`
	Path    string                `json:"path"`
	Entries []sshx.DirectoryEntry `json:"entries"`
}

type writeInput struct {
	Server         string `json:"server" jsonschema:"Server name as shown by servers_list"`
	Path           string `json:"path" jsonschema:"Absolute destination path on the remote server"`
	Content        string `json:"content" jsonschema:"Complete file content, encoded according to encoding"`
	Encoding       string `json:"encoding,omitempty" jsonschema:"utf8 (default) or base64"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty" jsonschema:"SHA-256 returned by server_read_file; prevents overwriting a changed file. Omit only when intentionally creating or replacing without a guard."`
	Mode           string `json:"mode,omitempty" jsonschema:"Octal permissions such as 0644; defaults to 0644"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"Execution timeout from 1 to 300 seconds; defaults to 60"`
	ApprovalID     int64  `json:"approval_id,omitempty" jsonschema:"Approval bound to this exact write"`
}

type writeOutput struct {
	Server string           `json:"server"`
	Result sshx.WriteResult `json:"result"`
}

type runInput struct {
	Server           string   `json:"server"`
	Executable       string   `json:"executable"`
	Arguments        []string `json:"arguments,omitempty"`
	WorkingDirectory string   `json:"working_directory,omitempty"`
	TimeoutSeconds   int      `json:"timeout_seconds,omitempty"`
	Risk             string   `json:"risk,omitempty" jsonschema:"read, change, or destructive; defaults to change"`
	ApprovalID       int64    `json:"approval_id,omitempty"`
}

type jobsInput struct {
	Limit int `json:"limit,omitempty"`
}

type jobSubmitInput struct {
	Name             string   `json:"name,omitempty"`
	Server           string   `json:"server"`
	JobType          string   `json:"job_type,omitempty" jsonschema:"health_check or command"`
	Executable       string   `json:"executable,omitempty"`
	Arguments        []string `json:"arguments,omitempty"`
	WorkingDirectory string   `json:"working_directory,omitempty"`
	TimeoutSeconds   int      `json:"timeout_seconds,omitempty"`
	MaxRetries       int      `json:"max_retries,omitempty"`
	Risk             string   `json:"risk,omitempty"`
	ApprovalID       int64    `json:"approval_id,omitempty"`
	ScheduleKind     string   `json:"schedule_kind,omitempty"`
	ScheduleValue    string   `json:"schedule_value,omitempty"`
	Timezone         string   `json:"timezone,omitempty"`
}

type jobIDInput struct {
	JobID int64 `json:"job_id" jsonschema:"Durable job run identifier"`
}

type monitorIDInput struct {
	MonitorID int64 `json:"monitor_id"`
}

type approvalsInput struct {
	Status string `json:"status,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

type approvalIDInput struct {
	ApprovalID int64 `json:"approval_id"`
}

type reasoningInput struct {
	Server    string `json:"server"`
	Objective string `json:"objective"`
}
type reasoningOutput struct {
	Result reasoningapp.RunResult `json:"result"`
}
type knowledgePageInput struct {
	Server string `json:"server"`
	After  int64  `json:"after,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

func New(
	repository repository,
	sshManager *sshx.Manager,
	version string,
	logger *slog.Logger,
	policies ...*controlpolicy.Service,
) *mcp.Server {
	return newServer(repository, sshManager, version, logger, nil, nil, policies...)
}

func NewForActor(
	repository repository,
	sshManager *sshx.Manager,
	version string,
	logger *slog.Logger,
	policyService *controlpolicy.Service,
	actor domain.Actor,
) *mcp.Server {
	return newServer(repository, sshManager, version, logger, &actor, nil, policyService)
}

func NewForActorWithReasoning(repository repository, sshManager *sshx.Manager, version string, logger *slog.Logger, policyService *controlpolicy.Service, reasoningService *reasoningapp.Service, actor domain.Actor) *mcp.Server {
	return newServer(repository, sshManager, version, logger, &actor, reasoningService, policyService)
}

func newServer(
	repository repository,
	sshManager *sshx.Manager,
	version string,
	logger *slog.Logger,
	visibleActor *domain.Actor,
	reasoningService *reasoningapp.Service,
	policies ...*controlpolicy.Service,
) *mcp.Server {
	svc := &service{store: repository, ssh: sshManager, reasoning: reasoningService}
	if len(policies) > 0 {
		svc.policy = policies[0]
	}
	server := mcp.NewServer(
		&mcp.Implementation{Name: "infraforge", Title: "InfraForge Server Manager", Version: version},
		&mcp.ServerOptions{Instructions: instructions, Logger: logger, Capabilities: &mcp.ServerCapabilities{}},
	)
	readOnly := mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPtr(false)}
	remoteRead := mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: boolPtr(true)}
	mutating := mcp.ToolAnnotations{
		ReadOnlyHint: false, DestructiveHint: boolPtr(true), IdempotentHint: false, OpenWorldHint: boolPtr(true),
	}

	mcp.AddTool(server, &mcp.Tool{
		Name: "servers_list", Title: "List managed servers",
		Description: "List configured servers without exposing credentials.",
		Annotations: &readOnly,
	}, svc.listServers)
	mcp.AddTool(server, &mcp.Tool{
		Name: "server_get", Title: "Get server details",
		Description: "Get non-secret configuration and last known status for one managed server.",
		Annotations: &readOnly,
	}, svc.getServer)
	mcp.AddTool(server, &mcp.Tool{
		Name: "server_check", Title: "Check server health",
		Description: "Connect over SSH and return typed identity, CPU, load, memory, swap, storage, block-device, network, root-disk, and latency status. This also pins a previously unseen SSH host key.",
		Annotations: &remoteRead,
	}, svc.checkServer)
	mcp.AddTool(server, &mcp.Tool{
		Name: "server_exec", Title: "Run remote command",
		Description: "Execute an exact shell command on a managed server. Output is capped at 1 MiB per stream. This tool can modify the remote system.",
		Annotations: &mutating,
	}, svc.exec)
	mcp.AddTool(server, &mcp.Tool{
		Name: "server_read_file", Title: "Read remote file",
		Description: "Read a remote file up to 4 MiB over SFTP and return its content, metadata, and SHA-256.",
		Annotations: &remoteRead,
	}, svc.readFile)
	mcp.AddTool(server, &mcp.Tool{
		Name: "server_list_directory", Title: "List remote directory",
		Description: "List up to 500 entries in an absolute remote directory over SFTP.",
		Annotations: &remoteRead,
	}, svc.listDirectory)
	mcp.AddTool(server, &mcp.Tool{
		Name: "server_write_file", Title: "Write remote file",
		Description: "Atomically write a complete remote file up to 4 MiB over SFTP. Pass expected_sha256 when updating a file to prevent lost updates.",
		Annotations: &mutating,
	}, svc.writeFile)
	mcp.AddTool(server, &mcp.Tool{
		Name: "server_run", Title: "Run a structured remote command",
		Description: "Run an executable with a structured argument array after server-side policy and approval checks.",
		Annotations: &mutating,
	}, svc.runStructured)
	mcp.AddTool(server, &mcp.Tool{
		Name: "monitors_list", Title: "List health monitors",
		Description: "List durable health monitors and their current state.",
		Annotations: &readOnly,
	}, svc.listMonitors)
	mcp.AddTool(server, &mcp.Tool{
		Name: "monitor_get", Title: "Get health monitor",
		Description: "Get one durable health monitor.",
		Annotations: &readOnly,
	}, svc.getMonitor)
	mcp.AddTool(server, &mcp.Tool{
		Name: "jobs_list", Title: "List durable jobs",
		Description: "List durable job definitions.",
		Annotations: &readOnly,
	}, svc.listJobs)
	mcp.AddTool(server, &mcp.Tool{
		Name: "job_submit", Title: "Submit durable work",
		Description: "Validate policy and approval, queue durable work, and return identifiers immediately.",
		Annotations: &mutating,
	}, svc.submitJob)
	mcp.AddTool(server, &mcp.Tool{
		Name: "job_status", Title: "Get job run status",
		Description: "Get durable job run state. Retained output is not returned through this tool.",
		Annotations: &readOnly,
	}, svc.jobStatus)
	mcp.AddTool(server, &mcp.Tool{
		Name: "job_cancel", Title: "Cancel a job run",
		Description: "Request cancellation for queued or running durable work.",
		Annotations: &mutating,
	}, svc.cancelJob)
	mcp.AddTool(server, &mcp.Tool{
		Name: "approvals_list", Title: "List approvals",
		Description: "List approval requests visible to the authenticated principal.",
		Annotations: &readOnly,
	}, svc.listApprovals)
	mcp.AddTool(server, &mcp.Tool{
		Name: "approval_status", Title: "Get approval status",
		Description: "Get immutable payload binding and current approval status.",
		Annotations: &readOnly,
	}, svc.approvalStatus)
	if reasoningService != nil {
		mcp.AddTool(server, &mcp.Tool{Name: "server_reason", Title: "Analyze server evidence", Description: "Assemble bounded authoritative evidence and return a validated advisory analysis. This never executes commands or actions.", Annotations: &readOnly}, svc.reasonServer)
	}
	mcp.AddTool(server, &mcp.Tool{Name: "server_log_evidence", Title: "Read persistent operational evidence", Description: "Read bounded, sanitized, normalized persistent log evidence for one authorized server.", Annotations: &readOnly}, svc.logEvidence)
	mcp.AddTool(server, &mcp.Tool{Name: "server_relationships", Title: "Read infrastructure relationships", Description: "Read bounded observed and inferred relationships while preserving class and provenance.", Annotations: &readOnly}, svc.relationships)
	mcp.AddTool(server, &mcp.Tool{Name: "discovery_schedule_get", Title: "Read recurring discovery status", Description: "Read the opt-in recurring discovery schedule and last outcome for one server.", Annotations: &readOnly}, svc.discoverySchedule)
	mcp.AddTool(server, &mcp.Tool{Name: "action_request_propose", Title: "Propose controlled action request", Description: "Propose a typed infrastructure action request (e.g. restart_service). This creates an untrusted proposal requiring policy and human approval.", Annotations: &mutating}, svc.proposeActionRequest)
	mcp.AddTool(server, &mcp.Tool{Name: "action_status_get", Title: "Get controlled action status", Description: "Get status, verification, and audit details for a proposed action request.", Annotations: &readOnly}, svc.getActionStatus)
	mcp.AddTool(server, &mcp.Tool{Name: "action_list", Title: "List controlled actions", Description: "List controlled action proposals and execution status for a server.", Annotations: &readOnly}, svc.listActions)
	mcp.AddTool(server, &mcp.Tool{Name: "action_catalog_list", Title: "List action catalog", Description: "List trusted server-side action catalog entries, risk levels, and autonomy eligibility.", Annotations: &readOnly}, svc.listCatalog)
	mcp.AddTool(server, &mcp.Tool{Name: "action_preview", Title: "Preview action execution", Description: "Generate server-side mutation-free preview of an action request.", Annotations: &readOnly}, svc.previewAction)
	mcp.AddTool(server, &mcp.Tool{Name: "incident_list", Title: "List incidents", Description: "List incidents and operational status.", Annotations: &readOnly}, svc.listIncidents)
	mcp.AddTool(server, &mcp.Tool{Name: "incident_get", Title: "Get incident details", Description: "Get details for one incident.", Annotations: &readOnly}, svc.getIncident)
	mcp.AddTool(server, &mcp.Tool{Name: "incident_timeline_get", Title: "Get incident timeline", Description: "Get append-only timeline events for an incident.", Annotations: &readOnly}, svc.getIncidentTimeline)
	mcp.AddTool(server, &mcp.Tool{Name: "autonomy_status_get", Title: "Get server autonomy status", Description: "Get autonomy mode (OFF, SHADOW, ACTIVE) and circuit-breaker status for a server.", Annotations: &readOnly}, svc.getAutonomyStatus)
	svc.addResourcesAndPrompts(server)
	if visibleActor != nil {
		var remove []string
		if !visibleActor.Can("servers.read") {
			remove = append(remove, "servers_list", "server_get")
		}
		if !visibleActor.Can("operations.read") {
			remove = append(remove, "server_check", "server_read_file", "server_list_directory")
		}
		if !visibleActor.Can("operations.write") {
			remove = append(remove, "server_write_file", "server_run")
		}
		if !visibleActor.Can("users.manage") || visibleActor.Type != "user" || !visibleActor.MFAVerified {
			remove = append(remove, "server_exec")
		}
		if !visibleActor.Can("jobs.read") {
			remove = append(remove, "monitors_list", "monitor_get", "jobs_list", "job_status")
		}
		if !visibleActor.Can("jobs.run") {
			remove = append(remove, "job_submit", "job_cancel")
		}
		if !visibleActor.Can("operations.write") && !visibleActor.Can("operations.approve") {
			remove = append(remove, "approvals_list", "approval_status")
		}
		if !visibleActor.Can("reasoning.run") {
			remove = append(remove, "server_reason")
		}
		if !visibleActor.Can("knowledge.logs.read") {
			remove = append(remove, "server_log_evidence")
		}
		if !visibleActor.Can("knowledge.relationships.read") {
			remove = append(remove, "server_relationships")
		}
		if !visibleActor.Can("discovery.schedule") {
			remove = append(remove, "discovery_schedule_get")
		}
		server.RemoveTools(remove...)
	}
	return server
}

func (s *service) logEvidence(ctx context.Context, _ *mcp.CallToolRequest, input knowledgePageInput) (*mcp.CallToolResult, map[string]any, error) {
	actor := actorForContext(ctx)
	if !actor.Can("knowledge.logs.read") {
		return nil, nil, controlpolicy.ErrDenied
	}
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, nil, err
	}
	if !actor.CanServer(server.ID) {
		return nil, nil, controlpolicy.ErrDenied
	}
	repo, ok := s.store.(interface {
		ListLogEvidence(context.Context, int64, int64, int) ([]domain.PersistentLogEvidence, bool, error)
	})
	if !ok {
		return nil, nil, errors.New("persistent log intelligence unavailable")
	}
	items, more, err := repo.ListLogEvidence(ctx, server.ID, input.After, input.Limit)
	return nil, map[string]any{"evidence": items, "more": more}, err
}
func (s *service) relationships(ctx context.Context, _ *mcp.CallToolRequest, input knowledgePageInput) (*mcp.CallToolResult, map[string]any, error) {
	actor := actorForContext(ctx)
	if !actor.Can("knowledge.relationships.read") {
		return nil, nil, controlpolicy.ErrDenied
	}
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, nil, err
	}
	if !actor.CanServer(server.ID) {
		return nil, nil, controlpolicy.ErrDenied
	}
	repo, ok := s.store.(interface {
		ListRelationships(context.Context, int64, int64, int, bool) ([]domain.InfrastructureRelationship, bool, error)
	})
	if !ok {
		return nil, nil, errors.New("relationships unavailable")
	}
	items, more, err := repo.ListRelationships(ctx, server.ID, input.After, input.Limit, false)
	return nil, map[string]any{"relationships": items, "more": more}, err
}
func (s *service) discoverySchedule(ctx context.Context, _ *mcp.CallToolRequest, input knowledgePageInput) (*mcp.CallToolResult, map[string]any, error) {
	actor := actorForContext(ctx)
	if !actor.Can("discovery.schedule") {
		return nil, nil, controlpolicy.ErrDenied
	}
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, nil, err
	}
	if !actor.CanServer(server.ID) {
		return nil, nil, controlpolicy.ErrDenied
	}
	repo, ok := s.store.(interface {
		GetDiscoverySchedule(context.Context, int64) (domain.DiscoverySchedule, error)
	})
	if !ok {
		return nil, nil, errors.New("discovery scheduling unavailable")
	}
	v, err := repo.GetDiscoverySchedule(ctx, server.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, map[string]any{"schedule": nil}, nil
	}
	return nil, map[string]any{"schedule": v}, err
}

func (s *service) reasonServer(ctx context.Context, _ *mcp.CallToolRequest, input reasoningInput) (*mcp.CallToolResult, reasoningOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("reasoning.run") || s.reasoning == nil {
		return nil, reasoningOutput{}, controlpolicy.ErrDenied
	}
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, reasoningOutput{}, err
	}
	if !actor.CanServer(server.ID) {
		return nil, reasoningOutput{}, controlpolicy.ErrDenied
	}
	if writer, ok := s.store.(interface {
		WriteAudit(context.Context, domain.AuditEvent) error
	}); ok {
		actorID := actor.ID
		event := domain.AuditEvent{ServerID: &server.ID, Action: "reasoning_run", Status: "started", Summary: "bounded infrastructure reasoning started", ActorType: actor.Type, ActorID: &actorID, RequestID: actor.RequestID, SourceIP: actor.SourceIP, Outcome: "started"}
		if err := writer.WriteAudit(ctx, event); err != nil {
			return nil, reasoningOutput{}, errors.New("reasoning was not started because audit recording failed")
		}
	} else {
		s.store.AddAudit(ctx, &server.ID, "reasoning_run", "started", "bounded infrastructure reasoning started")
	}
	result, err := s.reasoning.Run(ctx, reasoningapp.RunRequest{ServerID: server.ID, Requester: fmt.Sprintf("%s:%d", actor.Type, actor.ID), Objective: input.Objective, AllowLogEvidence: actor.Can("knowledge.logs.read"), AllowRelationships: actor.Can("knowledge.relationships.read")})
	if err != nil {
		s.store.AddAudit(context.WithoutCancel(ctx), &server.ID, "reasoning_run", "error", "bounded infrastructure reasoning failed")
		return nil, reasoningOutput{}, err
	}
	s.store.AddAudit(ctx, &server.ID, "reasoning_run", "success", "bounded infrastructure reasoning completed")
	return nil, reasoningOutput{Result: result}, nil
}

func (s *service) listServers(ctx context.Context, _ *mcp.CallToolRequest, input listServersInput) (*mcp.CallToolResult, listServersOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("servers.read") {
		return nil, listServersOutput{}, controlpolicy.ErrDenied
	}
	servers, err := s.store.ListServers(ctx)
	if err != nil {
		return nil, listServersOutput{}, err
	}
	if !input.IncludeDisabled {
		filtered := make([]domain.Server, 0, len(servers))
		for _, item := range servers {
			if item.Enabled && actor.CanServer(item.ID) {
				filtered = append(filtered, item)
			}
		}
		servers = filtered
	}
	return nil, listServersOutput{Servers: servers}, nil
}

func (s *service) getServer(ctx context.Context, _ *mcp.CallToolRequest, input serverRefInput) (*mcp.CallToolResult, getServerOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("servers.read") {
		return nil, getServerOutput{}, controlpolicy.ErrDenied
	}
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, getServerOutput{}, err
	}
	if !actor.CanServer(server.ID) {
		return nil, getServerOutput{}, controlpolicy.ErrDenied
	}
	server.Credential = ""
	server.KeyPassphrase = ""
	return nil, getServerOutput{Server: server.Server}, nil
}

func (s *service) checkServer(ctx context.Context, _ *mcp.CallToolRequest, input checkInput) (*mcp.CallToolResult, checkOutput, error) {
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, checkOutput{}, err
	}
	server, _, err = s.authorizeRemote(ctx, server, controlpolicy.Operation{
		Name: "server_check", ServerID: server.ID, ServerName: server.Name,
		Host: server.Host, Risk: "read",
	}, 0)
	if err != nil {
		return nil, checkOutput{}, err
	}
	checkCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	result := s.ssh.CheckWithHostKeyApproval(checkCtx, server, input.ApproveHostKey)
	_ = s.store.SaveCheck(ctx, server.ID, result)
	status := "success"
	if !result.OK {
		status = "error"
	}
	s.auditOutcome(ctx, server.ID, "server_check", status, safeSummary(result.Error, "health check completed"))
	if !result.OK {
		return nil, checkOutput{}, errors.New(result.Error)
	}
	return nil, checkOutput{Server: server.Name, Check: result}, nil
}

func (s *service) exec(ctx context.Context, _ *mcp.CallToolRequest, input execInput) (*mcp.CallToolResult, execOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("users.manage") || actor.Type != "user" || !actor.MFAVerified ||
		strings.TrimSpace(input.Justification) == "" {
		return nil, execOutput{}, errors.New("server_exec is administrator-only break-glass; justification and approval are required")
	}
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, execOutput{}, err
	}
	server, _, err = s.authorizeRemote(ctx, server, controlpolicy.Operation{
		Name: "server_exec", ServerID: server.ID, ServerName: server.Name, Host: server.Host,
		Executable: "sh", Arguments: []string{"-lc", input.Command}, Risk: "destructive",
		Reason: input.Justification,
	}, input.ApprovalID)
	if err != nil {
		return nil, execOutput{}, err
	}
	timeout, err := toolTimeout(input.TimeoutSeconds)
	if err != nil {
		return nil, execOutput{}, err
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	result, err := s.ssh.RunCommand(runCtx, server, input.Command)
	if err != nil {
		s.auditOutcome(ctx, server.ID, "server_exec", "error", safeSummary(err.Error(), "command failed"))
		return nil, execOutput{}, err
	}
	status := "success"
	if result.ExitCode != 0 {
		status = "nonzero_exit"
	}
	s.auditOutcome(ctx, server.ID, "server_exec", status,
		fmt.Sprintf("command completed with exit code %d (%d characters)", result.ExitCode, len(input.Command)))
	return nil, execOutput{Server: server.Name, Result: result}, nil
}

func (s *service) readFile(ctx context.Context, _ *mcp.CallToolRequest, input pathInput) (*mcp.CallToolResult, readOutput, error) {
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, readOutput{}, err
	}
	server, _, err = s.authorizeRemote(ctx, server, controlpolicy.Operation{
		Name: "server_read_file", ServerID: server.ID, ServerName: server.Name,
		Host: server.Host, Path: input.Path, Risk: "read",
	}, 0)
	if err != nil {
		return nil, readOutput{}, err
	}
	readCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	result, err := s.ssh.ReadFile(readCtx, server, input.Path)
	if err != nil {
		s.auditOutcome(ctx, server.ID, "server_read_file", "error", safeSummary(err.Error(), "read failed"))
		return nil, readOutput{}, err
	}
	s.auditOutcome(ctx, server.ID, "server_read_file", "success", "read "+result.Path)
	return nil, readOutput{Server: server.Name, File: result}, nil
}

func (s *service) listDirectory(ctx context.Context, _ *mcp.CallToolRequest, input pathInput) (*mcp.CallToolResult, directoryOutput, error) {
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, directoryOutput{}, err
	}
	server, _, err = s.authorizeRemote(ctx, server, controlpolicy.Operation{
		Name: "server_list_directory", ServerID: server.ID, ServerName: server.Name,
		Host: server.Host, Path: input.Path, Risk: "read",
	}, 0)
	if err != nil {
		return nil, directoryOutput{}, err
	}
	listCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	entries, err := s.ssh.ListDirectory(listCtx, server, input.Path)
	if err != nil {
		s.auditOutcome(ctx, server.ID, "server_list_directory", "error", safeSummary(err.Error(), "list failed"))
		return nil, directoryOutput{}, err
	}
	s.auditOutcome(ctx, server.ID, "server_list_directory", "success", "listed "+input.Path)
	return nil, directoryOutput{Server: server.Name, Path: input.Path, Entries: entries}, nil
}

func (s *service) writeFile(ctx context.Context, _ *mcp.CallToolRequest, input writeInput) (*mcp.CallToolResult, writeOutput, error) {
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, writeOutput{}, err
	}
	server, _, err = s.authorizeRemote(ctx, server, controlpolicy.Operation{
		Name: "server_write_file", ServerID: server.ID, ServerName: server.Name,
		Host: server.Host, Path: input.Path, Risk: "change",
	}, input.ApprovalID)
	if err != nil {
		return nil, writeOutput{}, err
	}
	timeout, err := toolTimeout(input.TimeoutSeconds)
	if err != nil {
		return nil, writeOutput{}, err
	}
	content, err := sshx.DecodeContent(input.Content, input.Encoding)
	if err != nil {
		return nil, writeOutput{}, err
	}
	mode, err := sshx.ParseMode(input.Mode)
	if err != nil {
		return nil, writeOutput{}, err
	}
	writeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	result, err := s.ssh.WriteFile(writeCtx, server, input.Path, content, input.ExpectedSHA256, mode)
	if err != nil {
		s.auditOutcome(ctx, server.ID, "server_write_file", "error", safeSummary(err.Error(), "write failed"))
		return nil, writeOutput{}, err
	}
	s.auditOutcome(ctx, server.ID, "server_write_file", "success",
		fmt.Sprintf("wrote %s (%d bytes)", result.Path, result.Bytes))
	return nil, writeOutput{Server: server.Name, Result: result}, nil
}

type controlStore interface {
	ListMonitors(context.Context, int) ([]domain.Monitor, error)
	GetMonitor(context.Context, int64) (domain.Monitor, error)
	ListJobs(context.Context, int) ([]domain.Job, error)
	SubmitJob(context.Context, domain.Actor, string, string, int64, domain.JobSpec, string) (domain.Job, domain.JobRun, error)
	GetJobRun(context.Context, int64, bool) (domain.JobRun, error)
	CancelJobRun(context.Context, int64) error
	ConfigureJobSchedule(context.Context, int64, string, string, string) (domain.Job, error)
	ListApprovals(context.Context, string, int) ([]domain.Approval, error)
	GetApproval(context.Context, int64) (domain.Approval, error)
	MonitoringHistory(context.Context, int64, int64, int) ([]domain.MonitoringPoint, error)
	ListAudit(context.Context, int) ([]domain.AuditEvent, error)
}

func (s *service) controls() (controlStore, error) {
	result, ok := s.store.(controlStore)
	if !ok {
		return nil, errors.New("durable control-plane store is unavailable")
	}
	return result, nil
}

func (s *service) runStructured(ctx context.Context, _ *mcp.CallToolRequest, input runInput) (*mcp.CallToolResult, execOutput, error) {
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, execOutput{}, err
	}
	risk := input.Risk
	if risk == "" {
		risk = "change"
	}
	if risk != "read" && risk != "change" && risk != "destructive" {
		return nil, execOutput{}, errors.New("risk must be read, change, or destructive")
	}
	server, _, err = s.authorizeRemote(ctx, server, controlpolicy.Operation{
		Name: "server_run", ServerID: server.ID, ServerName: server.Name, Host: server.Host,
		Executable: input.Executable, Arguments: input.Arguments,
		Path: input.WorkingDirectory, Risk: risk,
	}, input.ApprovalID)
	if err != nil {
		return nil, execOutput{}, err
	}
	timeout, err := toolTimeout(input.TimeoutSeconds)
	if err != nil {
		return nil, execOutput{}, err
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	result, err := s.ssh.RunStructured(runCtx, server, input.Executable, input.Arguments, input.WorkingDirectory)
	if err != nil {
		s.auditOutcome(ctx, server.ID, "server_run", "error", safeSummary(err.Error(), "structured command failed"))
		return nil, execOutput{}, err
	}
	s.auditOutcome(ctx, server.ID, "server_run", "success",
		fmt.Sprintf("structured command completed with exit code %d", result.ExitCode))
	return nil, execOutput{Server: server.Name, Result: result}, nil
}

func (s *service) listMonitors(ctx context.Context, _ *mcp.CallToolRequest, input jobsInput) (*mcp.CallToolResult, map[string]any, error) {
	if !actorForContext(ctx).Can("jobs.read") {
		return nil, nil, controlpolicy.ErrDenied
	}
	controls, err := s.controls()
	if err != nil {
		return nil, nil, err
	}
	items, err := controls.ListMonitors(ctx, input.Limit)
	return nil, map[string]any{"monitors": items}, err
}

func (s *service) getMonitor(ctx context.Context, _ *mcp.CallToolRequest, input monitorIDInput) (*mcp.CallToolResult, map[string]any, error) {
	if !actorForContext(ctx).Can("jobs.read") {
		return nil, nil, controlpolicy.ErrDenied
	}
	controls, err := s.controls()
	if err != nil {
		return nil, nil, err
	}
	item, err := controls.GetMonitor(ctx, input.MonitorID)
	return nil, map[string]any{"monitor": item}, err
}

func (s *service) listJobs(ctx context.Context, _ *mcp.CallToolRequest, input jobsInput) (*mcp.CallToolResult, map[string]any, error) {
	if !actorForContext(ctx).Can("jobs.read") {
		return nil, nil, controlpolicy.ErrDenied
	}
	controls, err := s.controls()
	if err != nil {
		return nil, nil, err
	}
	items, err := controls.ListJobs(ctx, input.Limit)
	return nil, map[string]any{"jobs": items}, err
}

func (s *service) submitJob(ctx context.Context, _ *mcp.CallToolRequest, input jobSubmitInput) (*mcp.CallToolResult, map[string]any, error) {
	actor := actorForContext(ctx)
	if !actor.Can("jobs.run") {
		return nil, nil, controlpolicy.ErrDenied
	}
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, nil, err
	}
	if input.JobType == "" {
		input.JobType = "command"
	}
	risk := input.Risk
	if input.JobType == "health_check" {
		risk = "read"
	} else if risk == "" {
		risk = "change"
	}
	if input.ScheduleKind != "" && input.ScheduleKind != "manual" && risk != "read" {
		return nil, nil, errors.New("automatic schedules are limited to read-only jobs")
	}
	if err := store.ValidateSchedule(input.ScheduleKind, input.ScheduleValue, input.Timezone); err != nil {
		return nil, nil, err
	}
	spec := domain.JobSpec{
		Executable: input.Executable, Arguments: input.Arguments,
		WorkingDirectory: input.WorkingDirectory, TimeoutSeconds: input.TimeoutSeconds,
		MaxRetries: input.MaxRetries, Risk: risk,
	}
	if spec.TimeoutSeconds == 0 {
		spec.TimeoutSeconds = 60
	}
	if s.policy == nil {
		return nil, nil, errors.New("policy service is unavailable")
	}
	operationName := "server_run"
	if input.JobType == "health_check" {
		operationName = "server_check"
	}
	decision, err := s.policy.Authorize(ctx, actor, controlpolicy.Operation{
		Name: operationName, ServerID: server.ID, ServerName: server.Name, Host: server.Host,
		Executable: spec.Executable, Arguments: spec.Arguments,
		Path: spec.WorkingDirectory, Risk: spec.Risk,
	}, input.ApprovalID)
	if err != nil {
		return nil, nil, err
	}
	var cidrs []string
	for _, prefix := range decision.TargetCIDRs {
		cidrs = append(cidrs, prefix.String())
	}
	spec.TargetCIDRs = strings.Join(cidrs, ",")
	spec.ApprovalID = input.ApprovalID
	if err := s.auditStart(ctx, server.ID, "job_submit", decision, input.ApprovalID); err != nil {
		return nil, nil, fmt.Errorf("audit recording failed; job was not queued: %w", err)
	}
	controls, err := s.controls()
	if err != nil {
		return nil, nil, err
	}
	job, run, err := controls.SubmitJob(ctx, actor, input.Name, input.JobType, server.ID, spec, "mcp")
	if err == nil && input.ScheduleKind != "" && input.ScheduleKind != "manual" {
		job, err = controls.ConfigureJobSchedule(ctx, job.ID, input.ScheduleKind,
			input.ScheduleValue, input.Timezone)
	}
	return nil, map[string]any{"job_id": job.ID, "run_id": run.ID, "status": run.Status}, err
}

func (s *service) jobStatus(ctx context.Context, _ *mcp.CallToolRequest, input jobIDInput) (*mcp.CallToolResult, map[string]any, error) {
	if !actorForContext(ctx).Can("jobs.read") {
		return nil, nil, controlpolicy.ErrDenied
	}
	controls, err := s.controls()
	if err != nil {
		return nil, nil, err
	}
	run, err := controls.GetJobRun(ctx, input.JobID, false)
	return nil, map[string]any{"run": run}, err
}

func (s *service) cancelJob(ctx context.Context, _ *mcp.CallToolRequest, input jobIDInput) (*mcp.CallToolResult, map[string]any, error) {
	if !actorForContext(ctx).Can("jobs.run") {
		return nil, nil, controlpolicy.ErrDenied
	}
	controls, err := s.controls()
	if err != nil {
		return nil, nil, err
	}
	err = controls.CancelJobRun(ctx, input.JobID)
	return nil, map[string]any{"cancel_requested": err == nil}, err
}

func (s *service) listApprovals(ctx context.Context, _ *mcp.CallToolRequest, input approvalsInput) (*mcp.CallToolResult, map[string]any, error) {
	actor := actorForContext(ctx)
	if !actor.Can("operations.write") && !actor.Can("operations.approve") {
		return nil, nil, controlpolicy.ErrDenied
	}
	controls, err := s.controls()
	if err != nil {
		return nil, nil, err
	}
	items, err := controls.ListApprovals(ctx, input.Status, input.Limit)
	return nil, map[string]any{"approvals": items}, err
}

func (s *service) approvalStatus(ctx context.Context, _ *mcp.CallToolRequest, input approvalIDInput) (*mcp.CallToolResult, map[string]any, error) {
	actor := actorForContext(ctx)
	if !actor.Can("operations.write") && !actor.Can("operations.approve") {
		return nil, nil, controlpolicy.ErrDenied
	}
	controls, err := s.controls()
	if err != nil {
		return nil, nil, err
	}
	item, err := controls.GetApproval(ctx, input.ApprovalID)
	return nil, map[string]any{"approval": item}, err
}

func (s *service) resolveServer(ctx context.Context, reference string) (domain.ServerSecret, error) {
	reference = strings.TrimSpace(reference)
	if reference == "" {
		return domain.ServerSecret{}, errors.New("server is required")
	}
	if id, err := strconv.ParseInt(reference, 10, 64); err == nil {
		server, getErr := s.store.GetServer(ctx, id)
		if getErr != nil {
			return domain.ServerSecret{}, getErr
		}
		return s.store.GetServerByName(ctx, server.Name)
	}
	return s.store.GetServerByName(ctx, reference)
}

func actorForContext(ctx context.Context) domain.Actor {
	if actor, ok := identity.ActorFromContext(ctx); ok {
		return actor
	}
	// Stdio is an explicitly local transport, and unit tests call handlers over
	// in-memory transports. HTTP requests always receive an authenticated actor
	// from the web security middleware before reaching MCP.
	return domain.Actor{
		Type: "local", Username: "local-stdio", MFAVerified: true,
		Permissions: map[string]bool{"*": true},
	}
}

func (s *service) authorizeRemote(
	ctx context.Context,
	server domain.ServerSecret,
	operation controlpolicy.Operation,
	approvalID int64,
) (domain.ServerSecret, controlpolicy.Decision, error) {
	if !server.Enabled {
		return domain.ServerSecret{}, controlpolicy.Decision{},
			fmt.Errorf("%w: server is disabled for MCP operations", controlpolicy.ErrDenied)
	}
	actor := actorForContext(ctx)
	if !actor.CanServer(server.ID) {
		return domain.ServerSecret{}, controlpolicy.Decision{}, controlpolicy.ErrDenied
	}
	if s.policy == nil {
		return server, controlpolicy.Decision{Allowed: true, Risk: operation.Risk}, nil
	}
	decision, err := s.policy.Authorize(ctx, actor, operation, approvalID)
	if err != nil {
		return domain.ServerSecret{}, decision, err
	}
	resolved, err := controlpolicy.ResolveAllowedTarget(ctx, server.Host, decision.TargetCIDRs)
	if err != nil {
		return domain.ServerSecret{}, decision, err
	}
	if err := s.auditStart(ctx, server.ID, operation.Name, decision, approvalID); err != nil {
		return domain.ServerSecret{}, decision, fmt.Errorf("audit recording failed; remote operation was not started: %w", err)
	}
	server.Host = resolved.String()
	return server, decision, nil
}

func (s *service) auditStart(
	ctx context.Context,
	serverID int64,
	action string,
	decision controlpolicy.Decision,
	approvalID int64,
) error {
	writer, ok := s.store.(interface {
		WriteAudit(context.Context, domain.AuditEvent) error
	})
	if !ok {
		s.store.AddAudit(ctx, &serverID, action, "started", "remote operation started")
		return nil
	}
	actor := actorForContext(ctx)
	var actorID, approval *int64
	if actor.ID != 0 {
		actorID = &actor.ID
	}
	if approvalID != 0 {
		approval = &approvalID
	}
	return writer.WriteAudit(ctx, domain.AuditEvent{
		ServerID: &serverID, Action: action, Status: "started", Summary: "remote operation authorized",
		ActorType: actor.Type, ActorID: actorID, RequestID: actor.RequestID,
		SourceIP: actor.SourceIP, PolicyDecision: decision.PolicyName,
		ApprovalID: approval, PayloadDigest: decision.Digest, Outcome: "started",
	})
}

func (s *service) auditOutcome(ctx context.Context, serverID int64, action, status, summary string) {
	writer, ok := s.store.(interface {
		WriteAudit(context.Context, domain.AuditEvent) error
	})
	if !ok {
		s.store.AddAudit(ctx, &serverID, action, status, summary)
		return
	}
	actor := actorForContext(ctx)
	var actorID *int64
	if actor.ID != 0 {
		actorID = &actor.ID
	}
	_ = writer.WriteAudit(ctx, domain.AuditEvent{
		ServerID: &serverID, Action: action, Status: status, Summary: summary,
		ActorType: actor.Type, ActorID: actorID, RequestID: actor.RequestID,
		SourceIP: actor.SourceIP, Outcome: status,
	})
}

func (s *service) addResourcesAndPrompts(server *mcp.Server) {
	readOnly := &mcp.Annotations{Audience: []mcp.Role{"assistant"}}
	for _, resource := range []*mcp.ResourceTemplate{
		{URITemplate: "infraforge://servers/{server}/status", Name: "server-status",
			Title: "Server status", Description: "Current non-secret server configuration and status.",
			MIMEType: "application/json", Annotations: readOnly},
		{URITemplate: "infraforge://servers/{server}/history", Name: "monitoring-history",
			Title: "Monitoring history", Description: "Recent health history for a server ID.",
			MIMEType: "application/json", Annotations: readOnly},
		{URITemplate: "infraforge://job-runs/{id}", Name: "job-run",
			Title: "Job run", Description: "Durable job run state without retained command output.",
			MIMEType: "application/json", Annotations: readOnly},
	} {
		server.AddResourceTemplate(resource, s.readResource)
	}
	server.AddResource(&mcp.Resource{
		URI: "infraforge://audit/recent", Name: "recent-audit", Title: "Recent audit events",
		Description: "Recent attributed audit events.", MIMEType: "application/json",
		Annotations: readOnly,
	}, s.readResource)
	for _, prompt := range []*mcp.Prompt{
		{Name: "diagnose_server", Title: "Diagnose a server", Description: "Inspect status and monitoring before suggesting a fix",
			Arguments: []*mcp.PromptArgument{{Name: "server", Description: "Server name", Required: true}}},
		{Name: "plan_safe_change", Title: "Plan a safe change", Description: "Create a policy-aware, reversible change plan",
			Arguments: []*mcp.PromptArgument{{Name: "server", Description: "Server name", Required: true}, {Name: "goal", Description: "Desired outcome", Required: true}}},
		{Name: "review_failed_run", Title: "Review a failed run", Description: "Analyze a failed durable job without exposing secrets",
			Arguments: []*mcp.PromptArgument{{Name: "run_id", Description: "Job run ID", Required: true}}},
	} {
		server.AddPrompt(prompt, s.getPrompt)
	}
}

func (s *service) readResource(ctx context.Context, request *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
	uri := request.Params.URI
	actor := actorForContext(ctx)
	var value any
	switch {
	case uri == "infraforge://audit/recent":
		if !actor.Can("audit.read") {
			return nil, controlpolicy.ErrDenied
		}
		controls, err := s.controls()
		if err != nil {
			return nil, err
		}
		value, err = controls.ListAudit(ctx, 50)
		if err != nil {
			return nil, err
		}
	case strings.HasPrefix(uri, "infraforge://servers/") && strings.HasSuffix(uri, "/status"):
		if !actor.Can("servers.read") {
			return nil, controlpolicy.ErrDenied
		}
		reference := strings.TrimSuffix(strings.TrimPrefix(uri, "infraforge://servers/"), "/status")
		server, err := s.resolveServer(ctx, reference)
		if err != nil {
			return nil, err
		}
		if !actor.CanServer(server.ID) {
			return nil, controlpolicy.ErrDenied
		}
		value = server.Server
	case strings.HasPrefix(uri, "infraforge://servers/") && strings.HasSuffix(uri, "/history"):
		if !actor.Can("jobs.read") {
			return nil, controlpolicy.ErrDenied
		}
		reference := strings.TrimSuffix(strings.TrimPrefix(uri, "infraforge://servers/"), "/history")
		id, err := strconv.ParseInt(reference, 10, 64)
		if err != nil || !actor.CanServer(id) {
			return nil, controlpolicy.ErrDenied
		}
		controls, err := s.controls()
		if err != nil {
			return nil, err
		}
		value, err = controls.MonitoringHistory(ctx, id, 0, 50)
		if err != nil {
			return nil, err
		}
	case strings.HasPrefix(uri, "infraforge://job-runs/"):
		if !actor.Can("jobs.read") {
			return nil, controlpolicy.ErrDenied
		}
		id, err := strconv.ParseInt(strings.TrimPrefix(uri, "infraforge://job-runs/"), 10, 64)
		if err != nil {
			return nil, mcp.ResourceNotFoundError(uri)
		}
		controls, err := s.controls()
		if err != nil {
			return nil, err
		}
		value, err = controls.GetJobRun(ctx, id, false)
		if err != nil {
			return nil, err
		}
	default:
		return nil, mcp.ResourceNotFoundError(uri)
	}
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return nil, err
	}
	return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{
		URI: uri, MIMEType: "application/json", Text: string(encoded),
	}}}, nil
}

func (s *service) getPrompt(_ context.Context, request *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
	arguments := request.Params.Arguments
	var text string
	switch request.Params.Name {
	case "diagnose_server":
		text = "Diagnose server " + arguments["server"] + ". Read its status and monitoring history first. Use read-only tools before proposing changes. Identify evidence, uncertainty, and the safest next check."
	case "plan_safe_change":
		text = "Plan this change for server " + arguments["server"] + ": " + arguments["goal"] + ". Use structured commands, identify the applicable policy and risk, require an immutable approval for risky work, and include verification and rollback."
	case "review_failed_run":
		text = "Review failed InfraForge run " + arguments["run_id"] + ". Inspect the run resource, server status, monitoring history, and recent audit events. Do not infer success when the outcome is marked unknown."
	default:
		return nil, errors.New("unknown prompt")
	}
	return &mcp.GetPromptResult{Messages: []*mcp.PromptMessage{{
		Role: "user", Content: &mcp.TextContent{Text: text},
	}}}, nil
}

func toolTimeout(seconds int) (time.Duration, error) {
	if seconds == 0 {
		seconds = 60
	}
	if seconds < 1 || seconds > 300 {
		return 0, errors.New("timeout_seconds must be between 1 and 300")
	}
	return time.Duration(seconds) * time.Second, nil
}

func safeSummary(errorText, fallback string) string {
	errorText = strings.TrimSpace(errorText)
	if errorText == "" {
		return fallback
	}
	if len(errorText) > 300 {
		return errorText[:300]
	}
	return errorText
}

func boolPtr(value bool) *bool {
	return &value
}

type actionProposeInput struct {
	Server      string `json:"server" jsonschema:"Server name as shown by servers_list"`
	ActionType  string `json:"action_type" jsonschema:"Action type, e.g. restart_service"`
	ServiceName string `json:"service_name" jsonschema:"Name of systemd service to restart"`
	Reason      string `json:"reason" jsonschema:"Operational justification"`
}

type actionProposeOutput struct {
	RequestID string `json:"request_id"`
	Status    string `json:"status"`
	Message   string `json:"message"`
}

type actionStatusInput struct {
	RequestID string `json:"request_id" jsonschema:"Action request ID"`
}

type actionStatusOutput struct {
	Request   domain.ActionRequest `json:"request"`
	Requester string               `json:"requester"`
	Status    string               `json:"status"`
}

type actionListInput struct {
	Server string `json:"server" jsonschema:"Server name as shown by servers_list"`
	Limit  int    `json:"limit,omitempty" jsonschema:"Maximum items to return; defaults to 20"`
}

type actionListOutput struct {
	Server  string                 `json:"server"`
	Actions []domain.ActionRequest `json:"actions"`
}

func (s *service) proposeActionRequest(ctx context.Context, _ *mcp.CallToolRequest, input actionProposeInput) (*mcp.CallToolResult, actionProposeOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("actions.request") {
		return nil, actionProposeOutput{}, errors.New("permission actions.request required")
	}
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, actionProposeOutput{}, err
	}
	if input.ActionType != string(domain.ActionRestartService) {
		return nil, actionProposeOutput{}, errors.New("only restart_service is supported initially")
	}
	if input.ServiceName == "" {
		return nil, actionProposeOutput{}, errors.New("service_name is required")
	}
	if input.Reason == "" {
		input.Reason = "proposed via MCP tool"
	}
	req := domain.ActionRequest{
		RequestID: "req-mcp-" + strconv.FormatInt(server.ID, 10) + "-" + strconv.FormatInt(time.Now().UnixNano(), 10),
		Target:    domain.ActionTarget{ServerID: server.ID, ResourceType: "service", Resource: input.ServiceName + ".service"},
		Type:      domain.ActionRestartService,
		Parameters: []domain.ActionParameter{
			{Name: "service_name", Type: domain.ActionParameterString, Value: input.ServiceName},
		},
		Reason:         input.Reason,
		Evidence:       []domain.EvidenceReference{{Kind: "mcp_proposal", Reference: actor.Username}},
		Confidence:     1.0,
		Risk:           domain.ActionRiskModerate,
		Scope:          domain.ActionScope{ServerIDs: []int64{server.ID}, Resources: []string{input.ServiceName + ".service"}},
		ExpectedResult: "active",
		RequestedAt:    time.Now().UTC(),
	}
	if err := s.store.CreateActionRequest(ctx, req, actor.Username, "submitted"); err != nil {
		return nil, actionProposeOutput{}, fmt.Errorf("create action request failed: %w", err)
	}
	return nil, actionProposeOutput{
		RequestID: req.RequestID,
		Status:    "submitted",
		Message:   fmt.Sprintf("Action request proposed: request_id=%s, status=submitted. Requester=%s. Requires human approval.", req.RequestID, actor.Username),
	}, nil
}

func (s *service) getActionStatus(ctx context.Context, _ *mcp.CallToolRequest, input actionStatusInput) (*mcp.CallToolResult, actionStatusOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("actions.read") {
		return nil, actionStatusOutput{}, errors.New("permission actions.read required")
	}
	if input.RequestID == "" {
		return nil, actionStatusOutput{}, errors.New("request_id is required")
	}
	req, requester, status, err := s.store.GetActionRequest(ctx, input.RequestID)
	if err != nil {
		return nil, actionStatusOutput{}, err
	}
	return nil, actionStatusOutput{
		Request:   req,
		Requester: requester,
		Status:    status,
	}, nil
}

func (s *service) listActions(ctx context.Context, _ *mcp.CallToolRequest, input actionListInput) (*mcp.CallToolResult, actionListOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("actions.read") {
		return nil, actionListOutput{}, errors.New("permission actions.read required")
	}
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, actionListOutput{}, err
	}
	if input.Limit <= 0 || input.Limit > 100 {
		input.Limit = 20
	}
	items, err := s.store.ListActionRequests(ctx, server.ID, input.Limit)
	if err != nil {
		return nil, actionListOutput{}, err
	}
	return nil, actionListOutput{
		Server:  server.Name,
		Actions: items,
	}, nil
}

type catalogListOutput struct {
	Catalog []actions.CatalogEntry `json:"catalog"`
}

func (s *service) listCatalog(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, catalogListOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("actions.read") {
		return nil, catalogListOutput{}, errors.New("permission actions.read required")
	}
	cat := actions.DefaultCatalog()
	return nil, catalogListOutput{Catalog: cat.List()}, nil
}

type actionPreviewInput struct {
	Server      string `json:"server" jsonschema:"Server name as shown by servers_list"`
	ActionType  string `json:"action_type" jsonschema:"Action type from Action Catalog (e.g. restart_service)"`
	ServiceName string `json:"service_name,omitempty" jsonschema:"Target systemd service name"`
	Reason      string `json:"reason,omitempty"`
}

type actionPreviewOutput struct {
	Preview actions.ActionPreview `json:"preview"`
}

func (s *service) previewAction(ctx context.Context, _ *mcp.CallToolRequest, input actionPreviewInput) (*mcp.CallToolResult, actionPreviewOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("actions.read") {
		return nil, actionPreviewOutput{}, errors.New("permission actions.read required")
	}
	server, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, actionPreviewOutput{}, err
	}

	req := domain.ActionRequest{
		Target: domain.ActionTarget{ServerID: server.ID, ResourceType: "service", Resource: input.ServiceName + ".service"},
		Type:   domain.ActionType(input.ActionType),
		Parameters: []domain.ActionParameter{
			{Name: "service_name", Type: domain.ActionParameterString, Value: input.ServiceName},
		},
		Reason: input.Reason,
	}

	previewEngine := actions.NewPreviewEngine(actions.DefaultCatalog(), nil, nil)
	preview, err := previewEngine.GeneratePreview(ctx, req)
	if err != nil {
		return nil, actionPreviewOutput{}, err
	}
	preview.ServerID = server.ID

	return nil, actionPreviewOutput{Preview: preview}, nil
}

type incidentListInput struct {
	Server string `json:"server,omitempty" jsonschema:"Optional server name filter"`
	Limit  int    `json:"limit,omitempty" jsonschema:"Maximum entries to return"`
}

type incidentListOutput struct {
	Incidents []domain.Incident `json:"incidents"`
}

func (s *service) listIncidents(ctx context.Context, _ *mcp.CallToolRequest, input incidentListInput) (*mcp.CallToolResult, incidentListOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("actions.read") {
		return nil, incidentListOutput{}, errors.New("permission actions.read required")
	}

	var serverID int64
	if input.Server != "" {
		srv, err := s.resolveServer(ctx, input.Server)
		if err != nil {
			return nil, incidentListOutput{}, err
		}
		serverID = srv.ID
	}
	limit := input.Limit
	if limit <= 0 {
		limit = 50
	}

	list, err := s.store.ListIncidents(ctx, serverID, limit)
	if err != nil {
		return nil, incidentListOutput{}, err
	}
	return nil, incidentListOutput{Incidents: list}, nil
}

type incidentGetInput struct {
	IncidentID string `json:"incident_id" jsonschema:"Incident identifier"`
}

type incidentGetOutput struct {
	Incident domain.Incident `json:"incident"`
}

func (s *service) getIncident(ctx context.Context, _ *mcp.CallToolRequest, input incidentGetInput) (*mcp.CallToolResult, incidentGetOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("actions.read") {
		return nil, incidentGetOutput{}, errors.New("permission actions.read required")
	}

	inc, err := s.store.GetIncident(ctx, input.IncidentID)
	if err != nil {
		return nil, incidentGetOutput{}, err
	}
	return nil, incidentGetOutput{Incident: inc}, nil
}

type incidentTimelineInput struct {
	IncidentID string `json:"incident_id" jsonschema:"Incident identifier"`
}

type incidentTimelineOutput struct {
	Timeline []domain.TimelineEvent `json:"timeline"`
}

func (s *service) getIncidentTimeline(ctx context.Context, _ *mcp.CallToolRequest, input incidentTimelineInput) (*mcp.CallToolResult, incidentTimelineOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("actions.read") {
		return nil, incidentTimelineOutput{}, errors.New("permission actions.read required")
	}

	events, err := s.store.GetIncidentTimeline(ctx, input.IncidentID)
	if err != nil {
		return nil, incidentTimelineOutput{}, err
	}
	return nil, incidentTimelineOutput{Timeline: events}, nil
}

type autonomyStatusInput struct {
	Server string `json:"server" jsonschema:"Server name as shown by servers_list"`
}

type autonomyStatusOutput struct {
	ServerID     int64               `json:"server_id"`
	AutonomyMode domain.AutonomyMode `json:"autonomy_mode"`
}

func (s *service) getAutonomyStatus(ctx context.Context, _ *mcp.CallToolRequest, input autonomyStatusInput) (*mcp.CallToolResult, autonomyStatusOutput, error) {
	actor := actorForContext(ctx)
	if !actor.Can("actions.read") {
		return nil, autonomyStatusOutput{}, errors.New("permission actions.read required")
	}

	srv, err := s.resolveServer(ctx, input.Server)
	if err != nil {
		return nil, autonomyStatusOutput{}, err
	}

	mode, err := s.store.GetServerAutonomyMode(ctx, srv.ID)
	if err != nil {
		mode = domain.AutonomyOff
	}
	return nil, autonomyStatusOutput{ServerID: srv.ID, AutonomyMode: mode}, nil
}
