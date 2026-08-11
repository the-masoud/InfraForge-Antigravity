package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/infraforge/infraforge/internal/actions"
	"github.com/infraforge/infraforge/internal/config"
	"github.com/infraforge/infraforge/internal/discovery/linux/sshtransport"
	"github.com/infraforge/infraforge/internal/discovery/linuxrun"
	"github.com/infraforge/infraforge/internal/discoveryapp"
	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/identity"
	"github.com/infraforge/infraforge/internal/incidents"
	"github.com/infraforge/infraforge/internal/jobs"
	"github.com/infraforge/infraforge/internal/knowledge"
	"github.com/infraforge/infraforge/internal/logsafe"
	"github.com/infraforge/infraforge/internal/mcpserver"
	"github.com/infraforge/infraforge/internal/metrics"
	controlpolicy "github.com/infraforge/infraforge/internal/policy"
	"github.com/infraforge/infraforge/internal/reasoning"
	"github.com/infraforge/infraforge/internal/reasoning/openaicompat"
	"github.com/infraforge/infraforge/internal/reasoningapp"
	"github.com/infraforge/infraforge/internal/sshx"
	"github.com/infraforge/infraforge/internal/store"
	"github.com/infraforge/infraforge/internal/vault"
	"github.com/infraforge/infraforge/internal/webui"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/term"
)

var version = "dev"

type readinessState struct {
	mu     sync.RWMutex
	ready  bool
	reason string
}

func (s *readinessState) set(ready bool, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ready = ready
	s.reason = reason
}

func (s *readinessState) get() (bool, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.ready, s.reason
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "infraforge:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	command := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		command = args[0]
		args = args[1:]
	}
	switch command {
	case "serve":
		return runHTTP(args)
	case "mcp-stdio":
		return runStdio(args)
	case "config":
		return runConfigCommand(args)
	case "migrate":
		return runMigrationCommand(args)
	case "admin":
		return runAdminCommand(args)
	case "backup":
		return runBackupCommand(args)
	case "key":
		return runKeyCommand(args)
	case "discovery":
		return runDiscoveryCommand(args)
	case "version":
		fmt.Println("InfraForge", version)
		return nil
	case "help", "-h", "--help":
		printHelp()
		return nil
	default:
		return fmt.Errorf("unknown command %q (try \"infraforge help\")", command)
	}
}

type probeCredentialProvider struct{ credential sshtransport.Credential }

func (provider probeCredentialProvider) Resolve(context.Context, sshtransport.Target) (sshtransport.Credential, error) {
	return provider.credential, nil
}

func runDiscoveryCommand(args []string) error {
	if len(args) != 1 || (args[0] != "probe" && args[0] != "validate-live") {
		return errors.New(`discovery requires "probe" or "validate-live"`)
	}
	if args[0] == "validate-live" {
		return runLiveDiscoveryValidation()
	}
	required := []string{"INFRAFORGE_PROBE_SERVER_ID", "INFRAFORGE_PROBE_HOST", "INFRAFORGE_PROBE_PORT",
		"INFRAFORGE_PROBE_USERNAME", "INFRAFORGE_PROBE_HOST_FINGERPRINT", "INFRAFORGE_PROBE_AUTH_TYPE",
		"INFRAFORGE_PROBE_TARGET_CIDRS"}
	var missing []string
	for _, name := range required {
		if strings.TrimSpace(os.Getenv(name)) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) != 0 {
		return fmt.Errorf("live probe configuration is incomplete; missing %s", strings.Join(missing, ", "))
	}
	serverID, err := strconv.ParseInt(os.Getenv("INFRAFORGE_PROBE_SERVER_ID"), 10, 64)
	if err != nil || serverID < 1 {
		return errors.New("INFRAFORGE_PROBE_SERVER_ID must be a positive integer")
	}
	port, err := strconv.Atoi(os.Getenv("INFRAFORGE_PROBE_PORT"))
	if err != nil || port < 1 || port > 65535 {
		return errors.New("INFRAFORGE_PROBE_PORT must be between 1 and 65535")
	}
	authType := strings.TrimSpace(os.Getenv("INFRAFORGE_PROBE_AUTH_TYPE"))
	credential := sshtransport.Credential{}
	switch authType {
	case domain.AuthPassword:
		credential.Secret = os.Getenv("INFRAFORGE_PROBE_PASSWORD")
	case domain.AuthPrivateKey:
		keyFile := strings.TrimSpace(os.Getenv("INFRAFORGE_PROBE_PRIVATE_KEY_FILE"))
		if keyFile == "" {
			return errors.New("INFRAFORGE_PROBE_PRIVATE_KEY_FILE is required for private_key authentication")
		}
		key, err := os.ReadFile(keyFile)
		if err != nil {
			return errors.New("read probe private key failed")
		}
		credential.Secret = string(key)
		credential.KeyPassphrase = os.Getenv("INFRAFORGE_PROBE_KEY_PASSPHRASE")
	default:
		return errors.New("INFRAFORGE_PROBE_AUTH_TYPE must be password or private_key")
	}
	if credential.Secret == "" {
		return errors.New("probe authentication secret is missing")
	}
	allowedNetworks, err := controlpolicy.ParseTargetCIDRs(os.Getenv("INFRAFORGE_PROBE_TARGET_CIDRS"))
	if err != nil || len(allowedNetworks) == 0 {
		return errors.New("INFRAFORGE_PROBE_TARGET_CIDRS must contain explicit valid CIDRs")
	}
	target := sshtransport.Target{ServerID: serverID, Address: strings.TrimSpace(os.Getenv("INFRAFORGE_PROBE_HOST")),
		Port: port, Username: strings.TrimSpace(os.Getenv("INFRAFORGE_PROBE_USERNAME")), AuthType: authType,
		HostFingerprint: strings.TrimSpace(os.Getenv("INFRAFORGE_PROBE_HOST_FINGERPRINT")), AllowedNetworks: allowedNetworks}
	manager := sshx.New(nil)
	connector, err := sshtransport.NewConnector(manager, probeCredentialProvider{credential: credential}, 10*time.Second)
	if err != nil {
		return err
	}
	runner, err := linuxrun.New(func(ctx context.Context, target sshtransport.Target) (linuxrun.ConnectedExecutor, error) {
		return connector.Connect(ctx, target)
	}, time.Now)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	result, err := runner.Run(ctx, target)
	if err != nil {
		return err
	}
	summary := struct {
		ServerID     int64                              `json:"serverId"`
		Source       domain.DiscoverySource             `json:"source"`
		Connected    bool                               `json:"connected"`
		System       []domain.DiscoveryCapabilityResult `json:"system"`
		Facts        []domain.DiscoveredFact            `json:"facts"`
		ServiceState domain.DiscoveryCapabilityState    `json:"serviceState"`
		ServiceCount int                                `json:"serviceCount"`
		PackageState domain.DiscoveryCapabilityState    `json:"packageState"`
		PackageCount int                                `json:"packageCount"`
		DurationMS   int64                              `json:"durationMs"`
	}{result.ServerID, result.Source, result.Connected, result.System.CapabilityResults, boundedProbeFacts(result.System.Facts, 5),
		result.Services.State(), len(result.Services.Items()), result.Packages.State(), len(result.Packages.Items()), result.Duration.Milliseconds()}
	return json.NewEncoder(os.Stdout).Encode(summary)
}

type liveValidationSummary struct {
	ServerID        int64                           `json:"serverId"`
	ServerName      string                          `json:"serverName"`
	Host            string                          `json:"host"`
	HostKeyVerified bool                            `json:"hostKeyVerified"`
	Authenticated   bool                            `json:"authenticated"`
	OS              string                          `json:"os"`
	OSVersion       string                          `json:"osVersion"`
	Kernel          string                          `json:"kernel"`
	Architecture    string                          `json:"architecture"`
	Hostname        string                          `json:"hostname"`
	LogicalCPUs     string                          `json:"logicalCpus"`
	MemoryBytes     string                          `json:"memoryBytes"`
	ServicesState   domain.DiscoveryCapabilityState `json:"servicesState"`
	ServicesCount   int                             `json:"servicesCount"`
	PackagesState   domain.DiscoveryCapabilityState `json:"packagesState"`
	PackagesCount   int                             `json:"packagesCount"`
	PersistenceOK   bool                            `json:"persistenceOk"`
	RunOutcome      string                          `json:"runOutcome"`
	FindingsCount   int                             `json:"findingsCount"`
	IntelligenceOK  bool                            `json:"intelligenceOk"`
}

func runLiveDiscoveryValidation() error {
	required := []string{"INFRAFORGE_PROBE_SERVER_ID", "INFRAFORGE_PROBE_HOST", "INFRAFORGE_PROBE_PORT",
		"INFRAFORGE_PROBE_USERNAME", "INFRAFORGE_PROBE_HOST_FINGERPRINT", "INFRAFORGE_PROBE_AUTH_TYPE",
		"INFRAFORGE_PROBE_TARGET_CIDRS"}
	var missing []string
	for _, name := range required {
		if strings.TrimSpace(os.Getenv(name)) == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) != 0 {
		return fmt.Errorf("live validation configuration is incomplete; missing %s", strings.Join(missing, ", "))
	}
	if strings.TrimSpace(os.Getenv("INFRAFORGE_PROBE_AUTH_TYPE")) != domain.AuthPassword {
		return errors.New("live validation currently requires password authentication")
	}
	password, err := liveProbePassword(os.Getenv("INFRAFORGE_PROBE_PASSWORD"), func() ([]byte, error) {
		fmt.Fprint(os.Stderr, "SSH password (input hidden): ")
		value, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		return value, err
	})
	if err != nil && os.Getenv("INFRAFORGE_PROBE_PASSWORD_STDIN") == "1" {
		password, err = readLiveProbePassword(os.Stdin)
	}
	if err != nil {
		return err
	}
	defer clearBytes(password)
	port, err := strconv.Atoi(os.Getenv("INFRAFORGE_PROBE_PORT"))
	if err != nil || port < 1 || port > 65535 {
		return errors.New("INFRAFORGE_PROBE_PORT must be between 1 and 65535")
	}
	networks, err := controlpolicy.ParseTargetCIDRs(os.Getenv("INFRAFORGE_PROBE_TARGET_CIDRS"))
	if err != nil || len(networks) == 0 {
		return errors.New("INFRAFORGE_PROBE_TARGET_CIDRS must contain explicit valid CIDRs")
	}
	dataDir, err := os.MkdirTemp("", "infraforge-phase3-live-*")
	if err != nil {
		return errors.New("create isolated validation directory failed")
	}
	defer os.RemoveAll(dataDir)
	previousMasterKey, hadMasterKey := os.LookupEnv("INFRAFORGE_MASTER_KEY")
	_ = os.Unsetenv("INFRAFORGE_MASTER_KEY")
	defer func() {
		if hadMasterKey {
			_ = os.Setenv("INFRAFORGE_MASTER_KEY", previousMasterKey)
		}
	}()
	credentialVault, err := vault.Open(dataDir)
	if err != nil {
		return errors.New("initialize isolated validation vault failed")
	}
	repository, err := store.Open(context.Background(), dataDir, credentialVault)
	if err != nil {
		return errors.New("initialize isolated validation store failed")
	}
	defer repository.Close()
	enabled := true
	server, err := repository.CreateServer(context.Background(), domain.ServerInput{
		Name: strings.TrimSpace(os.Getenv("INFRAFORGE_PROBE_SERVER_ID")), Host: strings.TrimSpace(os.Getenv("INFRAFORGE_PROBE_HOST")),
		Port: port, Username: strings.TrimSpace(os.Getenv("INFRAFORGE_PROBE_USERNAME")), AuthType: domain.AuthPassword,
		Password: string(password), Enabled: &enabled,
	})
	if err != nil {
		return errors.New("create isolated validation server failed")
	}
	if err := repository.PinHostKey(context.Background(), server.ID, strings.TrimSpace(os.Getenv("INFRAFORGE_PROBE_HOST_FINGERPRINT"))); err != nil {
		return errors.New("pin configured validation host identity failed")
	}
	manager := sshx.New(repository)
	service, err := discoveryapp.New(repository, manager, time.Now)
	if err != nil {
		return errors.New("initialize production discovery service failed")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	result, err := service.DiscoverServer(ctx, server.ID, networks)
	if err != nil {
		return err
	}
	intelligence, err := repository.ServerIntelligence(ctx, server.ID, 200)
	if err != nil {
		return errors.New("retrieve persisted server intelligence failed")
	}
	servicesCount, err := countInventory(ctx, repository, server.ID, domain.DiscoveryCapabilityServices)
	if err != nil {
		return errors.New("count persisted service inventory failed")
	}
	packagesCount, err := countInventory(ctx, repository, server.ID, domain.DiscoveryCapabilityInstalledPackages)
	if err != nil {
		return errors.New("count persisted package inventory failed")
	}
	facts := make(map[string]string, len(intelligence.Facts))
	for _, fact := range intelligence.Facts {
		facts[fact.Category+"."+fact.Name] = fact.Value
	}
	summary := liveValidationSummary{ServerID: server.ID, ServerName: server.Name, Host: server.Host,
		HostKeyVerified: result.Run.OverallOutcome != "failed", Authenticated: result.Run.OverallOutcome != "failed",
		OS: facts["system.os_name"], OSVersion: facts["system.os_version_id"], Kernel: facts["system.kernel_release"],
		Architecture: facts["system.machine_architecture"], Hostname: facts["system.hostname"],
		LogicalCPUs: facts["hardware.online_logical_cpu_count"], MemoryBytes: facts["hardware.mem_total_bytes"],
		ServicesState: result.Run.ServicesOutcome, ServicesCount: servicesCount, PackagesState: result.Run.PackagesOutcome,
		PackagesCount: packagesCount, PersistenceOK: intelligence.LatestRun != nil, RunOutcome: result.Run.OverallOutcome,
		FindingsCount: len(intelligence.Findings), IntelligenceOK: intelligence.Server.ID == server.ID && len(intelligence.Facts) > 0}
	return json.NewEncoder(os.Stdout).Encode(summary)
}

func liveProbePassword(configured string, prompt func() ([]byte, error)) ([]byte, error) {
	if configured != "" {
		return []byte(configured), nil
	}
	if prompt == nil || !term.IsTerminal(int(os.Stdin.Fd())) {
		return nil, errors.New("interactive terminal is required to read the SSH password")
	}
	value, err := prompt()
	if err != nil || len(value) == 0 {
		clearBytes(value)
		return nil, errors.New("read SSH password failed")
	}
	return value, nil
}

func clearBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

func readLiveProbePassword(reader io.Reader) ([]byte, error) {
	if reader == nil {
		return nil, errors.New("SSH password input is unavailable")
	}
	value, err := io.ReadAll(io.LimitReader(reader, 4097))
	if err != nil || len(value) > 4096 {
		clearBytes(value)
		return nil, errors.New("read SSH password failed")
	}
	value = []byte(strings.TrimRight(string(value), "\r\n"))
	if len(value) == 0 {
		return nil, errors.New("read SSH password failed")
	}
	return value, nil
}

func countInventory(ctx context.Context, repository *store.Store, serverID int64, scope domain.DiscoveryCapability) (int, error) {
	after, count := int64(0), 0
	for {
		items, more, err := repository.ListInventory(ctx, serverID, scope, after, 500)
		if err != nil {
			return 0, err
		}
		count += len(items)
		if !more || len(items) == 0 {
			return count, nil
		}
		after = items[len(items)-1].ID
	}
}

func boundedProbeFacts(facts []domain.DiscoveredFact, limit int) []domain.DiscoveredFact {
	if len(facts) < limit {
		limit = len(facts)
	}
	return append([]domain.DiscoveredFact(nil), facts[:limit]...)
}

func runHTTP(args []string) error {
	cfg, err := config.Load(args)
	if err != nil {
		return err
	}
	logger := newLogger(cfg)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	readiness := &readinessState{reason: "initializing"}
	repository, sshManager, cleanup, err := initialize(ctx, cfg)
	if err != nil {
		return err
	}
	defer cleanup()
	identityService := identity.New(repository)
	policyService := controlpolicy.New(repository)
	userCount, err := repository.UserCount(ctx)
	if err != nil {
		return fmt.Errorf("check administrator bootstrap: %w", err)
	}
	if userCount == 0 {
		return errors.New(`no administrator exists; run "infraforge admin bootstrap --username admin --password-file <protected-file>"`)
	}
	if legacy := strings.TrimSpace(os.Getenv("INFRAFORGE_MCP_TOKEN")); legacy != "" {
		if err := repository.ImportLegacyToken(ctx, legacy); err != nil {
			return fmt.Errorf("import legacy MCP token: %w", err)
		}
	}
	allowedNetworks, err := config.ParseAllowedNetworks(cfg.AllowedNetworks)
	if err != nil {
		return err
	}
	discoveryService, err := discoveryapp.New(repository, sshManager, time.Now)
	if err != nil {
		return fmt.Errorf("initialize discovery service: %w", err)
	}
	scheduler := jobs.New(repository, sshManager, logger)
	scheduler.ConfigureDiscovery(discoveryService, policyService, allowedNetworks, 2)
	if err := scheduler.Start(ctx); err != nil {
		return fmt.Errorf("start scheduler: %w", err)
	}
	metricsCollector := metrics.New(repository, sshManager, logger, cfg.MetricsInterval)
	metricsCollector.Start(ctx)
	readiness.set(true, "")
	contextAssembler := knowledge.NewAssembler(repository)
	var analyzer reasoning.Analyzer
	if cfg.ReasoningProvider == "openai_compatible" {
		analyzer, err = openaicompat.New(openaicompat.Config{Endpoint: cfg.ReasoningEndpoint, Model: cfg.ReasoningModel, APIKey: os.Getenv("INFRAFORGE_REASONING_API_KEY"), Timeout: cfg.ReasoningTimeout, MaxOutputBytes: cfg.ReasoningMaxOutputBytes, MaxConcurrency: cfg.ReasoningMaxConcurrency, MaxTokens: cfg.ReasoningMaxTokens})
		if err != nil {
			return fmt.Errorf("initialize reasoning provider: %w", err)
		}
	}
	reasoningService := reasoningapp.New(contextAssembler, analyzer, map[bool]string{true: cfg.ReasoningProvider, false: "not_configured"}[analyzer != nil], repository)

	mcpHTTP := mcp.NewStreamableHTTPHandler(func(request *http.Request) *mcp.Server {
		actor, _ := identity.ActorFromContext(request.Context())
		return mcpserver.NewForActorWithReasoning(repository, sshManager, version, logger, policyService, reasoningService, actor)
	}, &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 true,
		Logger:                       logger,
		MaxRequestBodyBytes:          4 << 20,
		PropagateRequestCancellation: true,
	})

	adminToken, mcpToken := accessTokens(cfg)
	validator := actions.NewPolicyValidator(repository)
	authorizer := actions.NewAuthorizer()
	checker := actions.NewPreconditionChecker(repository)
	executor := actions.NewExecutor(checker, sshManager, repository, repository, &actions.DummyEncryptor{})
	verifier := actions.NewVerifier(sshManager, repository)
	rollback := actions.NewRollbackExecutor(sshManager, repository)
	actionEngine := actions.NewActionEngine(validator, authorizer, executor, verifier, rollback, repository, 4)
	if count, err := actionEngine.RecoverCrashedExecutions(ctx); err != nil {
		logger.Error("action engine startup crash recovery failed", "error", err)
	} else if count > 0 {
		logger.Info("recovered in-flight action executions on startup", "count", count)
	}

	autonomyEngine := actions.NewAutonomyEngine(actions.DefaultCatalog(), repository)
	incidentEngine := incidents.NewIncidentEngine(repository, autonomyEngine, actionEngine)
	incidentWorker := incidents.NewIncidentWorker(repository, incidentEngine, 30*time.Second, logger)
	incidentWorker.Start(ctx)
	defer incidentWorker.Stop()

	web := webui.NewSecure(repository, sshManager, version, webui.SecurityOptions{
		AdminToken: adminToken, MCPToken: mcpToken, AllowedNetworks: allowedNetworks,
		Identity: identityService, SecureCookie: cfg.Mode == config.ModeProduction || cfg.TLSCertFile != "",
		Policy: policyService, ExternalURL: cfg.ExternalURL, Discovery: discoveryService, Reasoning: reasoningService,
		ActionEngine: actionEngine,
	}, logger, readiness.get)
	httpServer := &http.Server{
		Addr:              cfg.Listen,
		Handler:           web.Handler(mcpHTTP),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	errorsChannel := make(chan error, 1)
	go func() {
		logger.Info("InfraForge started",
			"url", cfg.ExternalURL,
			"mcp", cfg.ExternalURL+"/mcp",
			"data", cfg.DataDir,
			"mode", cfg.Mode,
			"tls", cfg.TLSCertFile != "",
			"admin_auth", adminToken != "",
			"mcp_auth", mcpToken != "",
			"network_rules", len(allowedNetworks))
		var serveErr error
		if cfg.TLSCertFile != "" {
			serveErr = httpServer.ListenAndServeTLS(cfg.TLSCertFile, cfg.TLSKeyFile)
		} else {
			serveErr = httpServer.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errorsChannel <- serveErr
		}
	}()

	select {
	case <-ctx.Done():
		readiness.set(false, "shutting_down")
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer shutdownCancel()
		logger.Info("shutting down InfraForge")
		httpErr := httpServer.Shutdown(shutdownCtx)
		schedulerErr := scheduler.Stop(shutdownCtx)
		metricsErr := metricsCollector.Stop(shutdownCtx)
		if httpErr != nil {
			return httpErr
		}
		if metricsErr != nil {
			return metricsErr
		}
		return schedulerErr
	case serveErr := <-errorsChannel:
		readiness.set(false, "listener_failed")
		return serveErr
	}
}

func runStdio(args []string) error {
	cfg, err := config.Load(args)
	if err != nil {
		return err
	}
	logger := newLogger(cfg)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	repository, sshManager, cleanup, err := initialize(ctx, cfg)
	if err != nil {
		return err
	}
	defer cleanup()
	count, err := repository.UserCount(ctx)
	if err != nil {
		return err
	}
	if count == 0 {
		return errors.New(`no administrator exists; run "infraforge admin bootstrap" first`)
	}
	server := mcpserver.New(repository, sshManager, version, logger, controlpolicy.New(repository))
	return server.Run(ctx, &mcp.StdioTransport{})
}

func runConfigCommand(args []string) error {
	if len(args) == 0 {
		return errors.New("config requires \"check\" or \"show\"")
	}
	action := args[0]
	cfg, err := config.Load(args[1:])
	if err != nil {
		return err
	}
	switch action {
	case "show":
		fmt.Print(config.Render(cfg))
		return nil
	case "check":
		if err := validateRuntimeConfig(cfg); err != nil {
			return err
		}
		databasePath, err := store.DatabasePath(cfg.DataDir)
		if err != nil {
			return err
		}
		status, err := store.CheckDatabase(context.Background(), databasePath, cfg.DatabaseBusyTimeout)
		if err != nil {
			return err
		}
		fmt.Printf("configuration valid; database current=%d latest=%d pending=%d\n",
			status.CurrentVersion, status.LatestVersion, len(status.Pending))
		return nil
	default:
		return fmt.Errorf("unknown config command %q", action)
	}
}

func runMigrationCommand(args []string) error {
	if len(args) == 0 {
		return errors.New("migrate requires \"status\" or \"up\"")
	}
	action := args[0]
	cfg, err := config.Load(args[1:])
	if err != nil {
		return err
	}
	if err := validateRuntimeConfig(cfg); err != nil {
		return err
	}
	databasePath, err := store.DatabasePath(cfg.DataDir)
	if err != nil {
		return err
	}
	switch action {
	case "status":
		status, err := store.InspectMigrations(context.Background(), databasePath, cfg.DatabaseBusyTimeout)
		if err != nil {
			return err
		}
		encoded, err := json.MarshalIndent(status, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(encoded))
		return nil
	case "up":
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			return fmt.Errorf("create data directory: %w", err)
		}
		credentialVault, err := vault.OpenWithOptions(cfg.DataDir, cfg.Mode == config.ModeDevelopment)
		if err != nil {
			return err
		}
		options := storeOptions(cfg)
		options.MigrationMode = store.MigrationModeAuto
		repository, err := store.OpenWithOptions(context.Background(), cfg.DataDir, credentialVault, options)
		if err != nil {
			return err
		}
		if err := repository.Close(); err != nil {
			return err
		}
		status, err := store.InspectMigrations(context.Background(), databasePath, cfg.DatabaseBusyTimeout)
		if err != nil {
			return err
		}
		fmt.Printf("database migrated to version %d\n", status.CurrentVersion)
		return nil
	default:
		return fmt.Errorf("unknown migrate command %q", action)
	}
}

func runAdminCommand(args []string) error {
	if len(args) == 0 {
		return errors.New(`admin requires "bootstrap" or "disable-mfa"`)
	}
	if args[0] == "disable-mfa" {
		return runDisableMFA(args[1:])
	}
	if args[0] != "bootstrap" {
		return fmt.Errorf("unknown admin command %q", args[0])
	}
	var username, passwordFile string
	configArgs := make([]string, 0, len(args))
	for index := 1; index < len(args); index++ {
		switch args[index] {
		case "--username":
			if index+1 >= len(args) {
				return errors.New("--username requires a value")
			}
			username = strings.TrimSpace(args[index+1])
			index++
		case "--password-file":
			if index+1 >= len(args) {
				return errors.New("--password-file requires a value")
			}
			passwordFile = args[index+1]
			index++
		default:
			configArgs = append(configArgs, args[index])
		}
	}
	if username == "" || passwordFile == "" {
		return errors.New("bootstrap requires --username and --password-file")
	}
	absolutePasswordFile, err := filepath.Abs(passwordFile)
	if err != nil {
		return fmt.Errorf("resolve password file: %w", err)
	}
	info, err := os.Stat(absolutePasswordFile)
	if err != nil {
		return fmt.Errorf("inspect password file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("password-file must be a regular file")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return errors.New("password-file must not be readable or writable by group or others")
	}
	passwordBytes, err := os.ReadFile(absolutePasswordFile)
	if err != nil {
		return fmt.Errorf("read password file: %w", err)
	}
	password := strings.TrimSpace(string(passwordBytes))
	cfg, err := config.Load(configArgs)
	if err != nil {
		return err
	}
	ctx := context.Background()
	repository, _, cleanup, err := initialize(ctx, cfg)
	if err != nil {
		return err
	}
	defer cleanup()
	user, err := identity.New(repository).BootstrapAdmin(ctx, username, "InfraForge Administrator", password)
	if err != nil {
		return err
	}
	fmt.Printf("administrator %q created (id=%d)\n", user.Username, user.ID)
	return nil
}

func runDisableMFA(args []string) error {
	var username string
	configArgs := make([]string, 0, len(args))
	for index := 0; index < len(args); index++ {
		if args[index] == "--username" {
			if index+1 >= len(args) {
				return errors.New("--username requires a value")
			}
			username = strings.TrimSpace(args[index+1])
			index++
		} else {
			configArgs = append(configArgs, args[index])
		}
	}
	if username == "" {
		return errors.New("disable-mfa requires --username")
	}
	cfg, err := config.Load(configArgs)
	if err != nil {
		return err
	}
	ctx := context.Background()
	repository, _, cleanup, err := initialize(ctx, cfg)
	if err != nil {
		return err
	}
	defer cleanup()
	if err := repository.DisableUserMFA(ctx, username); err != nil {
		return fmt.Errorf("disable MFA for %q: %w", username, err)
	}
	fmt.Printf("MFA disabled for %q; existing sessions revoked\n", username)
	return nil
}

func runBackupCommand(args []string) error {
	if len(args) == 0 {
		return errors.New(`backup requires "create", "list", "verify", or "restore"`)
	}
	action := args[0]
	var backupFile string
	configArgs := make([]string, 0, len(args))
	for index := 1; index < len(args); index++ {
		if args[index] == "--file" {
			if index+1 >= len(args) {
				return errors.New("--file requires a value")
			}
			backupFile = args[index+1]
			index++
		} else {
			configArgs = append(configArgs, args[index])
		}
	}
	cfg, err := config.Load(configArgs)
	if err != nil {
		return err
	}
	ctx := context.Background()
	switch action {
	case "create":
		manifest, path, err := store.CreateBackup(ctx, cfg.DataDir, cfg.DatabaseBusyTimeout, version)
		if err != nil {
			return err
		}
		fmt.Printf("backup created: %s\nsha256: %s\n", path, manifest.SHA256)
		return nil
	case "list":
		items, err := store.ListBackups(cfg.DataDir)
		if err != nil {
			return err
		}
		encoded, _ := json.MarshalIndent(items, "", "  ")
		fmt.Println(string(encoded))
		return nil
	case "verify":
		if backupFile == "" {
			return errors.New("backup verify requires --file")
		}
		manifest, err := store.VerifyBackup(ctx, backupFile, cfg.DatabaseBusyTimeout)
		if err != nil {
			return err
		}
		fmt.Printf("backup verified: %s (schema version %d, integrity %s)\n",
			manifest.DatabaseFile, manifest.ToVersion, manifest.IntegrityResult)
		return nil
	case "restore":
		if backupFile == "" {
			return errors.New("backup restore requires --file")
		}
		rollbackPath, err := store.RestoreBackupOffline(ctx, cfg.DataDir, backupFile, cfg.DatabaseBusyTimeout)
		if err != nil {
			return err
		}
		fmt.Printf("backup restored; previous database retained at %s\n", rollbackPath)
		return nil
	default:
		return fmt.Errorf("unknown backup command %q", action)
	}
}

func runKeyCommand(args []string) error {
	if len(args) == 0 || args[0] != "rotate" {
		return errors.New(`key requires "rotate --new-key-file <protected-file>"`)
	}
	var keyFile string
	configArgs := make([]string, 0, len(args))
	for index := 1; index < len(args); index++ {
		if args[index] == "--new-key-file" {
			if index+1 >= len(args) {
				return errors.New("--new-key-file requires a value")
			}
			keyFile = args[index+1]
			index++
		} else {
			configArgs = append(configArgs, args[index])
		}
	}
	if keyFile == "" {
		return errors.New("key rotate requires --new-key-file")
	}
	keyBytes, err := readProtectedFile(keyFile, "new-key-file")
	if err != nil {
		return err
	}
	defer clearBytes(keyBytes)
	replacement, err := vault.OpenKeyMaterial(strings.TrimSpace(string(keyBytes)))
	if err != nil {
		return fmt.Errorf("new-key-file is invalid: %w", err)
	}
	cfg, err := config.Load(configArgs)
	if err != nil {
		return err
	}
	ctx := context.Background()
	databasePath, err := store.DatabasePath(cfg.DataDir)
	if err != nil {
		return err
	}
	status, err := store.InspectMigrations(ctx, databasePath, cfg.DatabaseBusyTimeout)
	if err != nil {
		return err
	}
	if status.CurrentVersion != status.LatestVersion {
		return errors.New("key rotation requires a fully migrated database")
	}
	manifest, backupPath, err := store.CreateBackup(ctx, cfg.DataDir, cfg.DatabaseBusyTimeout, version)
	if err != nil {
		return fmt.Errorf("mandatory pre-rotation backup failed: %w", err)
	}
	if manifest.IntegrityResult != "ok" {
		return errors.New("mandatory pre-rotation backup did not pass integrity verification")
	}
	current, err := vault.OpenWithOptions(cfg.DataDir, false)
	if err != nil {
		return err
	}
	options := storeOptions(cfg)
	options.MigrationMode = store.MigrationModeManual
	repository, err := store.OpenWithOptions(ctx, cfg.DataDir, current, options)
	if err != nil {
		return err
	}
	defer repository.Close()
	if err := repository.RotateEncryption(ctx, replacement); err != nil {
		return fmt.Errorf("rotate encrypted data: %w", err)
	}
	fmt.Printf("encrypted data rotated; verified backup retained at %s\n", backupPath)
	fmt.Println("install the protected replacement key before the next InfraForge start; retain the old key until validation completes")
	return nil
}

func readProtectedFile(path, label string) ([]byte, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve %s: %w", label, err)
	}
	info, err := os.Stat(absolute)
	if err != nil {
		return nil, fmt.Errorf("inspect %s: %w", label, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file", label)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s must not be readable or writable by group or others", label)
	}
	content, err := os.ReadFile(absolute)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", label, err)
	}
	return content, nil
}

func initialize(ctx context.Context, cfg config.Config) (*store.Store, *sshx.Manager, func(), error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, nil, nil, fmt.Errorf("create data directory: %w", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(cfg.DataDir, 0o700); err != nil {
			return nil, nil, nil, fmt.Errorf("secure data directory: %w", err)
		}
	}
	credentialVault, err := vault.OpenWithOptions(cfg.DataDir, cfg.Mode == config.ModeDevelopment)
	if err != nil {
		return nil, nil, nil, err
	}
	repository, err := store.OpenWithOptions(ctx, cfg.DataDir, credentialVault, storeOptions(cfg))
	if err != nil {
		return nil, nil, nil, err
	}
	manager := sshx.New(repository)
	return repository, manager, func() { _ = repository.Close() }, nil
}

func storeOptions(cfg config.Config) store.OpenOptions {
	return store.OpenOptions{
		DataDir:         cfg.DataDir,
		BusyTimeout:     cfg.DatabaseBusyTimeout,
		AppVersion:      version,
		MigrationMode:   cfg.MigrationMode,
		BackupRetention: 5,
	}
}

func validateRuntimeConfig(cfg config.Config) error {
	allowGenerate := cfg.Mode == config.ModeDevelopment
	if err := vault.Validate(cfg.DataDir, allowGenerate); err != nil {
		return err
	}
	writableDirectory := cfg.DataDir
	if info, err := os.Stat(cfg.DataDir); err == nil {
		if !info.IsDir() {
			return errors.New("data_dir must be a directory")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect data_dir: %w", err)
	} else {
		writableDirectory = filepath.Dir(cfg.DataDir)
		if parentInfo, parentErr := os.Stat(writableDirectory); parentErr != nil {
			return fmt.Errorf("data_dir parent is not accessible: %w", parentErr)
		} else if !parentInfo.IsDir() {
			return errors.New("data_dir parent must be a directory")
		}
	}
	probe, err := os.CreateTemp(writableDirectory, ".infraforge-permission-check-*")
	if err != nil {
		return fmt.Errorf("data_dir is not writable: %w", err)
	}
	probePath := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probePath)
		return fmt.Errorf("verify data_dir write access: %w", err)
	}
	if err := os.Remove(probePath); err != nil {
		return fmt.Errorf("clean up data_dir permission check: %w", err)
	}
	databasePath, err := store.DatabasePath(cfg.DataDir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(databasePath); err == nil {
		file, openErr := os.OpenFile(databasePath, os.O_RDWR, 0)
		if openErr != nil {
			return fmt.Errorf("database is not writable: %w", openErr)
		}
		if closeErr := file.Close(); closeErr != nil {
			return fmt.Errorf("verify database write access: %w", closeErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("inspect database: %w", err)
	}
	return nil
}

func newLogger(cfg config.Config) *slog.Logger {
	var level slog.Level
	switch cfg.LogLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	options := &slog.HandlerOptions{Level: level}
	var handler slog.Handler
	if cfg.LogFormat == "json" {
		handler = slog.NewJSONHandler(os.Stderr, options)
	} else {
		handler = slog.NewTextHandler(os.Stderr, options)
	}
	return slog.New(logsafe.NewHandler(handler))
}

func accessTokens(cfg config.Config) (string, string) {
	adminToken := strings.TrimSpace(os.Getenv("INFRAFORGE_ADMIN_TOKEN"))
	mcpToken := strings.TrimSpace(os.Getenv("INFRAFORGE_MCP_TOKEN"))
	if cfg.Mode == config.ModeDevelopment && adminToken == "" && mcpToken == "" {
		legacy := strings.TrimSpace(os.Getenv("INFRAFORGE_API_TOKEN"))
		if legacy != "" {
			adminToken = legacy
			mcpToken = legacy
		}
	}
	return adminToken, mcpToken
}

func printHelp() {
	fmt.Printf(`InfraForge %s — local SSH control plane with MCP tools

Usage:
  infraforge [serve] [options]      Start the web UI, API, and HTTP MCP endpoint
  infraforge mcp-stdio [options]    Run MCP over stdin/stdout for local clients
  infraforge config check [options] Validate configuration and database access
  infraforge config show [options]  Print resolved redacted configuration
  infraforge migrate status         Show current and pending database migrations
  infraforge migrate up             Back up and apply database migrations
  infraforge admin bootstrap        Create the first password-only administrator
  infraforge admin disable-mfa      Disable MFA for an existing local user
  infraforge backup create          Create and verify an online SQLite backup
  infraforge backup list            List backup manifests
  infraforge backup verify --file   Verify checksum and SQLite integrity
  infraforge backup restore --file  Restore a backup while InfraForge is stopped
	infraforge key rotate --new-key-file Rotate encrypted data offline after a verified backup
  infraforge discovery probe        Run one explicit verified read-only Linux discovery probe
  infraforge discovery validate-live Run isolated persisted validation; securely prompts for a missing password
  infraforge version                Print the version

Configuration precedence:
  compiled defaults < TOML file < environment < CLI flags

Common options:
  --config <path>
  --mode development|production
  --data-dir <path>
  --listen 127.0.0.1:8741
  --external-url http://127.0.0.1:8741
  --log-level debug|info|warn|error
  --log-format text|json
  --tls-cert-file <path>
  --tls-key-file <path>
  --allowed-networks 127.0.0.0/8,::1/128
  --database-busy-timeout 5s
  --shutdown-timeout 10s
	--metrics-interval 1m
  --migration-mode auto|manual

Secrets:
  INFRAFORGE_MASTER_KEY             Required in production
  INFRAFORGE_ADMIN_TOKEN            Deprecated compatibility admin token
  INFRAFORGE_MCP_TOKEN              Deprecated token imported for 30 days
  INFRAFORGE_API_TOKEN              Deprecated development-only shared token
`, version)
}
