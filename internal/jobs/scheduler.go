package jobs

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/infraforge/infraforge/internal/discoveryapp"
	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/logintelligence"
	"github.com/infraforge/infraforge/internal/policy"
	"github.com/infraforge/infraforge/internal/sshx"
	"github.com/infraforge/infraforge/internal/store"
)

const retainedOutputLimit = 64 << 10

type Scheduler struct {
	store *store.Store
	ssh   *sshx.Manager
	log   *slog.Logger
	owner string

	mu                sync.Mutex
	serverLocks       map[int64]*sync.Mutex
	cancel            context.CancelFunc
	wait              sync.WaitGroup
	discovery         *discoveryapp.Service
	discoveryPolicy   *policy.Service
	discoveryNetworks []netip.Prefix
	discoverySlots    chan struct{}
}

func (s *Scheduler) ConfigureDiscovery(service *discoveryapp.Service, policyService *policy.Service, networks []netip.Prefix, concurrency int) {
	if concurrency < 1 {
		concurrency = 2
	}
	if concurrency > 8 {
		concurrency = 8
	}
	s.discovery = service
	s.discoveryPolicy = policyService
	s.discoveryNetworks = append([]netip.Prefix(nil), networks...)
	s.discoverySlots = make(chan struct{}, concurrency)
}

func New(repository *store.Store, sshManager *sshx.Manager, logger *slog.Logger) *Scheduler {
	return &Scheduler{
		store: repository, ssh: sshManager, log: logger,
		owner:       fmt.Sprintf("worker-%d", time.Now().UTC().UnixNano()),
		serverLocks: make(map[int64]*sync.Mutex),
	}
}

func (s *Scheduler) Start(parent context.Context) error {
	ctx, cancel := context.WithCancel(parent)
	s.cancel = cancel
	if err := s.store.RecoverJobRuns(ctx); err != nil {
		return err
	}
	if err := s.store.RecoverDiscoverySchedules(ctx, time.Now().UTC()); err != nil {
		return err
	}
	s.wait.Add(1)
	go s.loop(ctx)
	return nil
}

func (s *Scheduler) Stop(ctx context.Context) error {
	if s.cancel != nil {
		s.cancel()
	}
	done := make(chan struct{})
	go func() {
		s.wait.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Scheduler) loop(ctx context.Context) {
	defer s.wait.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.tick(ctx)
		}
	}
}

func (s *Scheduler) tick(ctx context.Context) {
	leased, err := s.store.AcquireSchedulerLease(ctx, "primary", s.owner, 10*time.Second)
	if err != nil {
		s.log.Error("scheduler lease failed", "error", err)
		return
	}
	if !leased {
		return
	}
	if err := s.store.EnqueueDueJob(ctx, time.Now().UTC()); err != nil &&
		!errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrConflict) {
		s.log.Error("enqueue scheduled job failed", "error", err)
	}
	if monitor, err := s.store.ClaimDueMonitor(ctx, time.Now().UTC()); err == nil {
		s.wait.Add(1)
		go func() {
			defer s.wait.Done()
			s.runMonitor(ctx, monitor)
		}()
	} else if !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrConflict) {
		s.log.Error("claim monitor failed", "error", err)
	}
	if claimed, err := s.store.ClaimJobRun(ctx, s.owner, 2*time.Minute); err == nil {
		s.wait.Add(1)
		go func() {
			defer s.wait.Done()
			s.runJob(ctx, claimed)
		}()
	} else if !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrConflict) {
		s.log.Error("claim job failed", "error", err)
	}
	_ = s.store.DeleteExpiredHistory(ctx)
	_, _ = s.store.ExpireInferredRelationships(ctx, time.Now().UTC())
	_, _ = s.store.RefreshKnowledgeFreshness(ctx, time.Now().UTC())
	s.deliverAlert(ctx)
	if s.discovery != nil {
		if schedule, claimErr := s.store.ClaimDueDiscovery(ctx, time.Now().UTC()); claimErr == nil {
			select {
			case s.discoverySlots <- struct{}{}:
				s.wait.Add(1)
				go func() { defer s.wait.Done(); defer func() { <-s.discoverySlots }(); s.runDiscovery(ctx, schedule) }()
			default:
				_ = s.store.FinishScheduledDiscovery(context.Background(), schedule.ServerID, false, "global_concurrency_limit", time.Now().UTC())
			}
		} else if !errors.Is(claimErr, store.ErrNotFound) && !errors.Is(claimErr, store.ErrConflict) {
			s.log.Error("claim recurring discovery failed", "error", claimErr)
		}
	}
}

func (s *Scheduler) runDiscovery(parent context.Context, schedule domain.DiscoverySchedule) {
	serverID := schedule.ServerID
	if err := s.store.WriteAudit(parent, domain.AuditEvent{ServerID: &serverID, Action: "scheduled_discovery", Status: "started", Summary: "recurring read-only discovery started", ActorType: "system", PolicyDecision: "operator_enabled_schedule", Outcome: "started"}); err != nil {
		_ = s.store.FinishScheduledDiscovery(context.Background(), schedule.ServerID, false, "audit_unavailable", time.Now().UTC())
		return
	}
	ctx, cancel := context.WithTimeout(parent, 2*time.Minute)
	defer cancel()
	fail := func(code string) {
		_ = s.store.FinishScheduledDiscovery(context.Background(), schedule.ServerID, false, code, time.Now().UTC())
		_ = s.store.WriteAudit(context.Background(), domain.AuditEvent{ServerID: &serverID, Action: "scheduled_discovery", Status: "error", Summary: "recurring read-only discovery did not run", ActorType: "system", PolicyDecision: "operator_enabled_schedule", Outcome: code})
	}
	server, err := s.store.GetServer(ctx, schedule.ServerID)
	if err != nil {
		fail("server_unavailable")
		return
	}
	if s.discoveryPolicy == nil {
		fail("policy_unavailable")
		return
	}
	decision, err := s.discoveryPolicy.Authorize(ctx, domain.Actor{Type: "system", Permissions: map[string]bool{"*": true}}, policy.Operation{Name: "server_discover", ServerID: server.ID, ServerName: server.Name, Host: server.Host, Risk: "read"}, 0)
	if err != nil {
		fail("policy_denied")
		return
	}
	networks := decision.TargetCIDRs
	if len(networks) == 0 {
		networks = s.discoveryNetworks
	}
	result, err := s.discovery.DiscoverServer(ctx, schedule.ServerID, networks)
	success := err == nil && (result.Run.OverallOutcome == "success" || result.Run.OverallOutcome == "partial")
	if success {
		s.refreshLogKnowledge(ctx, schedule.ServerID, networks)
	}
	code := ""
	if err != nil {
		code = "discovery_failed"
		if errors.Is(err, store.ErrConflict) {
			code = "overlap_skipped"
		}
	}
	if finishErr := s.store.FinishScheduledDiscovery(context.Background(), schedule.ServerID, success, code, time.Now().UTC()); finishErr != nil {
		s.log.Error("finish recurring discovery failed", "server_id", schedule.ServerID, "error", finishErr)
	}
	status := "success"
	if !success {
		status = "error"
	}
	_ = s.store.WriteAudit(context.Background(), domain.AuditEvent{ServerID: &serverID, Action: "scheduled_discovery", Status: status, Summary: "recurring read-only discovery completed", ActorType: "system", PolicyDecision: "operator_enabled_schedule", Outcome: status})
}

func (s *Scheduler) refreshLogKnowledge(ctx context.Context, serverID int64, allowedNetworks []netip.Prefix) {
	server, err := s.store.GetServerSecret(ctx, serverID)
	if err != nil {
		return
	}
	resolved, err := policy.ResolveAllowedTarget(ctx, server.Host, allowedNetworks)
	if err != nil {
		return
	}
	server.Host = resolved.String()
	logCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	entries, err := s.ssh.ReadJournal(logCtx, server, "", 100, 60, false, "info", false)
	if err != nil {
		return
	}
	items, err := logintelligence.Normalize(serverID, domain.LogSourceSystem, entries, time.Now().UTC())
	if err != nil {
		return
	}
	for _, item := range items {
		if _, err = s.store.UpsertLogEvidence(ctx, item); err != nil {
			return
		}
	}
	_, _ = s.store.PruneLogEvidence(ctx, time.Now().UTC())
}

func (s *Scheduler) deliverAlert(ctx context.Context) {
	alert, err := s.store.PendingAlert(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return
	}
	if err != nil {
		s.log.Error("claim alert failed", "error", err)
		return
	}
	endpoints, err := s.store.AlertWebhooks(ctx)
	if err != nil {
		s.log.Error("load alert webhooks failed", "error", err)
		return
	}
	if len(endpoints) == 0 {
		return
	}
	allSucceeded := true
	client := &http.Client{Timeout: 10 * time.Second}
	for _, endpoint := range endpoints {
		body, err := alertDestinationPayload(endpoint.Webhook.Type, alert)
		if err != nil {
			allSucceeded = false
			continue
		}
		mac := hmac.New(sha256.New, []byte(endpoint.Secret))
		_, _ = mac.Write(body)
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint.Webhook.URL, bytes.NewReader(body))
		if err == nil {
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("X-InfraForge-Event-ID", strconv.FormatInt(alert.ID, 10))
			request.Header.Set("X-InfraForge-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
			response, sendErr := client.Do(request)
			if sendErr != nil || response.StatusCode < 200 || response.StatusCode >= 300 {
				allSucceeded = false
			}
			if response != nil {
				response.Body.Close()
			}
		} else {
			allSucceeded = false
		}
	}
	if err := s.store.RecordAlertDelivery(context.Background(), alert.ID, allSucceeded); err != nil {
		s.log.Error("record alert delivery failed", "alert_id", alert.ID, "error", err)
	}
}

func alertDestinationPayload(destinationType string, alert domain.Alert) ([]byte, error) {
	switch destinationType {
	case "", "generic":
		return json.Marshal(map[string]any{"event": "infraforge.alert", "alert": alert})
	case "slack":
		return json.Marshal(map[string]any{"text": fmt.Sprintf("InfraForge alert #%d [%s]: %s", alert.ID, alert.State, alert.Summary)})
	default:
		return nil, errors.New("unsupported alert destination type")
	}
}

func (s *Scheduler) runJob(parent context.Context, claimed store.ClaimedRun) {
	lock := s.serverLock(claimed.Run.ServerID)
	lock.Lock()
	defer lock.Unlock()
	var actorID, approvalID *int64
	if claimed.Actor.ID != 0 {
		actorID = &claimed.Actor.ID
	}
	if claimed.ApprovalID != 0 {
		approvalID = &claimed.ApprovalID
	}
	if err := s.store.WriteAudit(parent, domain.AuditEvent{
		ServerID: &claimed.Run.ServerID, Action: "job_run", Status: "started",
		Summary: "durable remote operation started", ActorType: claimed.Actor.Type,
		ActorID: actorID, ApprovalID: approvalID, PayloadDigest: claimed.PayloadDigest,
		PolicyDecision: "authorized_at_submission", Outcome: "started",
	}); err != nil {
		_ = s.store.FinishJobRun(context.Background(), claimed.Run.ID, "failed", -1, "", "",
			false, "audit_unavailable", "operation was not started because audit recording failed")
		return
	}
	server, err := s.store.GetServerSecret(parent, claimed.Run.ServerID)
	if err != nil {
		_ = s.store.FinishJobRun(context.Background(), claimed.Run.ID, "failed", -1, "", "",
			false, "server_unavailable", err.Error())
		return
	}
	targetCIDRs, err := policy.ParseTargetCIDRs(claimed.Spec.TargetCIDRs)
	if err != nil {
		_ = s.store.FinishJobRun(context.Background(), claimed.Run.ID, "failed", -1, "", "",
			false, "invalid_target_policy", "job target policy is invalid")
		return
	}
	resolved, err := policy.ResolveAllowedTarget(parent, server.Host, targetCIDRs)
	if err != nil {
		_ = s.store.FinishJobRun(context.Background(), claimed.Run.ID, "failed", -1, "", "",
			false, "target_denied", err.Error())
		return
	}
	server.Host = resolved.String()
	timeout := time.Duration(claimed.Spec.TimeoutSeconds) * time.Second
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	stopCancellationWatch := make(chan struct{})
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCancellationWatch:
				return
			case <-ticker.C:
				if s.store.JobCancellationRequested(context.Background(), claimed.Run.ID) {
					cancel()
					return
				}
			}
		}
	}()
	defer close(stopCancellationWatch)

	var result sshx.CommandResult
	var runErr error
	attempts := 1
	if claimed.Spec.Risk == "read" {
		attempts += claimed.Spec.MaxRetries
	}
	for attempt := 0; attempt < attempts; attempt++ {
		if claimed.Spec.Executable == "" {
			check := s.ssh.Check(ctx, server)
			if check.OK {
				result = sshx.CommandResult{ExitCode: 0, Stdout: formatCheck(check)}
				runErr = nil
				break
			}
			runErr = errors.New(check.Error)
		} else {
			result, runErr = s.ssh.RunStructured(ctx, server, claimed.Spec.Executable,
				claimed.Spec.Arguments, claimed.Spec.WorkingDirectory)
		}
		if runErr == nil || ctx.Err() != nil {
			break
		}
	}
	stdout, stdoutTruncated := capText(result.Stdout)
	stderr, stderrTruncated := capText(result.Stderr)
	status, errorCode, errorSummary := "succeeded", "", ""
	if ctx.Err() != nil {
		if s.store.JobCancellationRequested(context.Background(), claimed.Run.ID) {
			status, errorCode, errorSummary = "cancelled", "cancelled", "job was cancelled"
		} else if claimed.Spec.Risk == "read" {
			status, errorCode, errorSummary = "failed", "timeout", "job timed out"
		} else {
			status, errorCode, errorSummary = "outcome_unknown", "timeout_unknown", "remote outcome is unknown after timeout or shutdown"
		}
	} else if runErr != nil || result.ExitCode != 0 {
		status, errorCode = "failed", "remote_command_failed"
		errorSummary = safeError(runErr, result.ExitCode)
	}
	if err := s.store.FinishJobRun(context.Background(), claimed.Run.ID, status, result.ExitCode,
		stdout, stderr, result.Truncated || stdoutTruncated || stderrTruncated,
		errorCode, errorSummary); err != nil {
		s.log.Error("finish job failed", "job_run_id", claimed.Run.ID, "error", err)
	}
}

func (s *Scheduler) runMonitor(ctx context.Context, monitor domain.Monitor) {
	if monitor.TargetType != "server" {
		s.log.Warn("server-group monitor is pending target expansion", "monitor_id", monitor.ID)
		return
	}
	lock := s.serverLock(monitor.TargetID)
	lock.Lock()
	defer lock.Unlock()
	server, err := s.store.GetServerSecret(ctx, monitor.TargetID)
	point := domain.MonitoringPoint{
		MonitorID: monitor.ID, ServerID: monitor.TargetID, CheckedAt: time.Now().UTC(),
	}
	if err != nil {
		point.State, point.ErrorCode, point.ErrorSummary = "offline", "server_unavailable", err.Error()
		_ = s.store.RecordMonitoringPoint(context.Background(), point)
		return
	}
	resolved, resolveErr := policy.ResolveAllowedTarget(ctx, server.Host, nil)
	if resolveErr != nil {
		point.State, point.ErrorCode, point.ErrorSummary = "offline", "target_denied", resolveErr.Error()
		_ = s.store.RecordMonitoringPoint(context.Background(), point)
		return
	}
	server.Host = resolved.String()
	checkCtx, cancel := context.WithTimeout(ctx, time.Duration(monitor.TimeoutSeconds)*time.Second)
	defer cancel()
	check := s.ssh.Check(checkCtx, server)
	point.LatencyMS, point.Hostname, point.OS, point.Kernel =
		check.LatencyMS, check.Hostname, check.OS, check.Kernel
	point.DiskPercent = parseDiskPercent(check.Disk)
	if check.OK {
		point.State = "online"
	} else {
		point.State, point.ErrorCode, point.ErrorSummary = "offline", "health_check_failed", check.Error
	}
	_ = s.store.SaveCheck(context.Background(), server.ID, check)
	if err := s.store.RecordMonitoringPoint(context.Background(), point); err != nil {
		s.log.Error("record monitor result failed", "monitor_id", monitor.ID, "error", err)
	}
}

func (s *Scheduler) serverLock(id int64) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.serverLocks[id] == nil {
		s.serverLocks[id] = &sync.Mutex{}
	}
	return s.serverLocks[id]
}

func capText(value string) (string, bool) {
	if len(value) <= retainedOutputLimit {
		return value, false
	}
	return value[:retainedOutputLimit], true
}

func safeError(err error, exitCode int) string {
	if err != nil {
		text := err.Error()
		if len(text) > 500 {
			text = text[:500]
		}
		return text
	}
	return "remote command exited with code " + strconv.Itoa(exitCode)
}

func formatCheck(check domain.CheckResult) string {
	return fmt.Sprintf("hostname=%s\nos=%s\nkernel=%s\nuptime=%s\ndisk=%s\nlatency_ms=%d\n",
		check.Hostname, check.OS, check.Kernel, check.Uptime, check.Disk, check.LatencyMS)
}

var percentPattern = regexp.MustCompile(`(?:^|\s)(\d+(?:\.\d+)?)%`)

func parseDiskPercent(value string) float64 {
	match := percentPattern.FindStringSubmatch(strings.TrimSpace(value))
	if len(match) != 2 {
		return 0
	}
	result, _ := strconv.ParseFloat(match[1], 64)
	return result
}
