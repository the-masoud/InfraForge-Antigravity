package webui

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	controlpolicy "github.com/infraforge/infraforge/internal/policy"
)

func (s *Server) serverStatus(w http.ResponseWriter, r *http.Request) {
	server, ok := s.authorizeReadOnlySSH(w, r, "server_status", "/usr/bin/lscpu", nil)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	status, err := s.ssh.CollectStatus(ctx, server)
	if err != nil {
		s.observabilityError(w, r, server.ID, "server_status", err)
		return
	}
	check := domain.CheckResult{
		OK: true, LatencyMS: status.LatencyMS, Hostname: status.Hostname,
		Kernel: status.Kernel, OS: status.OS, Uptime: status.Uptime, Status: &status,
	}
	if status.RootDisk != nil {
		check.Disk = fmt.Sprintf("%s %.1f%%", status.RootDisk.Mountpoint, status.RootDisk.UsedPercent)
	}
	_ = s.store.SaveCheck(r.Context(), server.ID, check)
	current, err := s.store.GetServer(r.Context(), server.ID)
	if err != nil {
		current = server.Server
	}
	s.observabilityOutcome(r, server.ID, "server_status", "success", "server status collected")
	writeJSON(w, http.StatusOK, map[string]any{"server": current, "status": status})
}

func (s *Server) serverServices(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	state := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("state")))
	category := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("category")))
	if name != "" && !safeServiceFilter(name) {
		writeAPIError(w, http.StatusBadRequest, "invalid_service_filter", "service filter contains unsupported characters")
		return
	}
	switch state {
	case "", "all", "active", "inactive", "failed", "enabled":
	default:
		writeAPIError(w, http.StatusBadRequest, "invalid_service_state", "state must be active, inactive, failed, enabled, or all")
		return
	}
	switch category {
	case "", "all", "web", "database", "docker", "system", "other":
	default:
		writeAPIError(w, http.StatusBadRequest, "invalid_service_category", "category must be web, database, docker, system, other, or all")
		return
	}
	server, ok := s.authorizeReadOnlySSH(w, r, "server_services", "/usr/bin/systemctl", []string{name, state, category})
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	services, err := s.ssh.ListServices(ctx, server, name, state, category)
	if err != nil {
		s.observabilityError(w, r, server.ID, "server_services", err)
		return
	}
	failed := services
	if state != "failed" {
		failed, err = s.ssh.ListServices(ctx, server, "", "failed", "")
		if err != nil {
			s.observabilityError(w, r, server.ID, "server_services", err)
			return
		}
	}
	s.observabilityOutcome(r, server.ID, "server_services", "success", "read-only service list collected")
	writeJSON(w, http.StatusOK, map[string]any{
		"services": services, "count": len(services),
		"failedServices": failed, "failedCount": len(failed),
	})
}

func (s *Server) serverReport(w http.ResponseWriter, r *http.Request) {
	server, ok := s.authorizeReadOnlySSH(w, r, "server_report", "/usr/bin/lscpu", nil)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	report, err := s.collectServerReport(ctx, server)
	if err != nil {
		s.observabilityError(w, r, server.ID, "server_report", err)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="infraforge-server-%d-report.json"`, server.ID))
	s.observabilityOutcome(r, server.ID, "server_report", "success", "bounded read-only server report exported")
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) collectServerReport(ctx context.Context, server domain.ServerSecret) (domain.ServerReport, error) {
	status, err := s.ssh.CollectStatus(ctx, server)
	if err != nil {
		return domain.ServerReport{}, err
	}
	allServices, err := s.ssh.ListServices(ctx, server, "", "all", "")
	if err != nil {
		return domain.ServerReport{}, err
	}
	logs, err := s.ssh.ReadJournal(ctx, server, "", 50, 60, false, "info", false)
	if err != nil {
		return domain.ServerReport{}, err
	}
	publicServer, err := s.store.GetServer(ctx, server.ID)
	if err != nil {
		publicServer = server.Server
	}
	serviceSummary := summarizeServices(allServices)
	logSummary := summarizeLogs(logs)
	report := domain.ServerReport{
		GeneratedAt: time.Now().UTC(), Server: domain.ReportServer{
			ID: publicServer.ID, Name: publicServer.Name, Host: publicServer.Host,
			Port: publicServer.Port, Username: publicServer.Username, Tags: publicServer.Tags,
			LastCheckedAt: publicServer.LastCheckedAt, LastStatus: publicServer.LastStatus,
			Hostname: status.Hostname, OS: status.OS, Kernel: status.Kernel,
			Uptime: status.Uptime, LatencyMS: status.LatencyMS,
		},
		Overview: domain.ReportOverview{
			Hostname: status.Hostname, OS: status.OS, Kernel: status.Kernel,
			Uptime: status.Uptime, LatencyMS: status.LatencyMS,
			LastCheckedAt: publicServer.LastCheckedAt, LastStatus: publicServer.LastStatus,
		},
		Hardware: domain.ReportHardware{
			CPU: status.CPU, Load: status.Load, Memory: status.Memory, Swap: status.Swap,
			ProcessCount: status.ProcessCount, TopCPUProcesses: status.TopCPUProcesses,
			TopMemoryProcesses: status.TopMemoryProcesses,
		},
		Storage: domain.ReportStorage{RootDisk: status.RootDisk, Filesystems: status.Filesystems, BlockDevices: status.BlockDevices},
		Network: domain.ReportNetwork{Interfaces: status.NetworkInterfaces}, Services: serviceSummary,
		RecentLogs: logSummary, Security: domain.ReportSecurity{
			RedactionApplied: true, SafeMode: true, AuthenticationLogsBlocked: true,
			HTTPAccessDumpsExcluded: true, MaximumLogLines: 200,
			MaximumLogRangeMinutes: 1440, MaximumMessageBytes: 4096,
		},
	}
	return report, nil
}

func (s *Server) serverLogs(w http.ResponseWriter, r *http.Request) {
	lines, err := boundedIntQuery(r, "lines", 100, 1, 200)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_log_lines", err.Error())
		return
	}
	sinceMinutes, err := boundedIntQuery(r, "sinceMinutes", 60, 1, 1440)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_log_range", err.Error())
		return
	}
	service := strings.TrimSpace(r.URL.Query().Get("service"))
	if service != "" && (!safeServiceFilter(service) || sensitiveServiceFilter(service)) {
		writeAPIError(w, http.StatusForbidden, "log_source_denied", "authentication and authorization service logs are not available")
		return
	}
	scope := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scope")))
	if scope == "" {
		scope = "system"
	}
	if scope != "system" && scope != "application" {
		writeAPIError(w, http.StatusBadRequest, "invalid_log_scope", "scope must be system or application")
		return
	}
	severity := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("severity")))
	if severity == "" {
		severity = "info"
	}
	if severity != "info" && severity != "warn" && severity != "error" && severity != "critical" {
		writeAPIError(w, http.StatusBadRequest, "invalid_log_severity", "severity must be info, warn, error, or critical")
		return
	}
	includeDebug := false
	if raw := strings.TrimSpace(r.URL.Query().Get("includeDebug")); raw != "" {
		includeDebug, err = strconv.ParseBool(raw)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "invalid_debug_option", "includeDebug must be true or false")
			return
		}
	}
	server, ok := s.authorizeReadOnlySSH(w, r, "server_logs", "/usr/bin/journalctl",
		[]string{service, strconv.Itoa(lines), strconv.Itoa(sinceMinutes), scope, severity, strconv.FormatBool(includeDebug)})
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	entries, err := s.ssh.ReadJournal(ctx, server, service, lines, sinceMinutes, scope == "application", severity, includeDebug)
	if err != nil {
		s.observabilityError(w, r, server.ID, "server_logs", err)
		return
	}
	s.observabilityOutcome(r, server.ID, "server_logs", "success", "bounded redacted journal entries collected")
	writeJSON(w, http.StatusOK, map[string]any{
		"entries": entries, "count": len(entries),
		"scope": scope, "severity": severity, "includeDebug": includeDebug,
		"bounds": map[string]int{"lines": lines, "sinceMinutes": sinceMinutes},
	})
}

func summarizeServices(services []domain.ServiceStatus) domain.ReportServicesSummary {
	summary := domain.ReportServicesSummary{Total: len(services), Categories: map[string]int{}}
	for _, service := range services {
		summary.Categories[service.Category]++
		if service.ActiveState == "active" {
			summary.Running++
		}
		if service.ActiveState == "failed" {
			summary.Failed++
			summary.FailedList = append(summary.FailedList, service)
		}
		if service.EnabledState == "enabled" {
			summary.Enabled++
		}
	}
	return summary
}

func summarizeLogs(entries []domain.JournalEntry) domain.ReportLogsSummary {
	summary := domain.ReportLogsSummary{Scope: "system", Count: len(entries), Severity: map[string]int{}, Entries: entries}
	for _, entry := range entries {
		summary.Severity[entry.Priority]++
	}
	return summary
}

func (s *Server) authorizeReadOnlySSH(
	w http.ResponseWriter,
	r *http.Request,
	operationName, executable string,
	arguments []string,
) (domain.ServerSecret, bool) {
	if !requirePermission(w, r, "operations.read") {
		return domain.ServerSecret{}, false
	}
	id, ok := parseID(w, r)
	if !ok {
		return domain.ServerSecret{}, false
	}
	server, err := s.store.GetServerSecret(r.Context(), id)
	if err != nil {
		s.storeError(w, err)
		return domain.ServerSecret{}, false
	}
	if s.policy == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "policy_unavailable", "policy service is unavailable")
		return domain.ServerSecret{}, false
	}
	actor, _ := identity.ActorFromContext(r.Context())
	decision, err := s.policy.Authorize(r.Context(), actor, controlpolicy.Operation{
		Name: operationName, ServerID: server.ID, ServerName: server.Name,
		Host: server.Host, Executable: executable, Arguments: arguments, Risk: "read",
	}, 0)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, "policy_denied", err.Error())
		return domain.ServerSecret{}, false
	}
	resolved, err := controlpolicy.ResolveAllowedTarget(r.Context(), server.Host, decision.TargetCIDRs)
	if err != nil {
		writeAPIError(w, http.StatusForbidden, "target_denied", err.Error())
		return domain.ServerSecret{}, false
	}
	event := auditForRequest(r, &id, operationName, "started", "read-only observability request started")
	event.PolicyDecision, event.PayloadDigest = decision.PolicyName, decision.Digest
	if err := s.audit(r.Context(), event); err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "audit_unavailable",
			"operation was not started because audit recording failed")
		return domain.ServerSecret{}, false
	}
	server.Host = resolved.String()
	return server, true
}

func (s *Server) observabilityError(
	w http.ResponseWriter,
	r *http.Request,
	serverID int64,
	action string,
	err error,
) {
	s.observabilityOutcome(r, serverID, action, "error", "observability request failed")
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) ||
		strings.Contains(strings.ToLower(err.Error()), "canceled") {
		writeAPIError(w, http.StatusGatewayTimeout, "ssh_timeout", "SSH observability request timed out")
		return
	}
	writeAPIError(w, http.StatusBadGateway, "ssh_observability_failed", "the read-only SSH operation failed")
}

func (s *Server) observabilityOutcome(
	r *http.Request,
	serverID int64,
	action, status, summary string,
) {
	event := auditForRequest(r, &serverID, action, status, summary)
	_ = s.audit(r.Context(), event)
}

func boundedIntQuery(r *http.Request, name string, fallback, minimum, maximum int) (int, error) {
	value := strings.TrimSpace(r.URL.Query().Get(name))
	if value == "" {
		return fallback, nil
	}
	parsed, err := strconv.Atoi(value)
	if err != nil || parsed < minimum || parsed > maximum {
		return 0, fmt.Errorf("%s must be between %d and %d", name, minimum, maximum)
	}
	return parsed, nil
}

func safeServiceFilter(value string) bool {
	if len(value) > 128 || value == "" {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			strings.ContainsRune("_.@-", character) {
			continue
		}
		return false
	}
	return true
}

func sensitiveServiceFilter(value string) bool {
	value = strings.ToLower(strings.TrimSuffix(value, ".service"))
	for _, prefix := range []string{"ssh", "sshd", "sudo", "su", "login", "systemd-logind", "polkit", "gdm", "lightdm", "user@"} {
		if value == prefix || strings.HasPrefix(value, prefix+"@") {
			return true
		}
	}
	return false
}
