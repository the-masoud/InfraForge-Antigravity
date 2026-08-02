package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/infraforge/infraforge/internal/config"
	"github.com/infraforge/infraforge/internal/identity"
	"github.com/infraforge/infraforge/internal/jobs"
	"github.com/infraforge/infraforge/internal/logsafe"
	"github.com/infraforge/infraforge/internal/mcpserver"
	"github.com/infraforge/infraforge/internal/metrics"
	controlpolicy "github.com/infraforge/infraforge/internal/policy"
	"github.com/infraforge/infraforge/internal/sshx"
	"github.com/infraforge/infraforge/internal/store"
	"github.com/infraforge/infraforge/internal/vault"
	"github.com/infraforge/infraforge/internal/webui"
	"github.com/modelcontextprotocol/go-sdk/mcp"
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
	scheduler := jobs.New(repository, sshManager, logger)
	if err := scheduler.Start(ctx); err != nil {
		return fmt.Errorf("start scheduler: %w", err)
	}
	metricsCollector := metrics.New(repository, sshManager, logger, cfg.MetricsInterval)
	metricsCollector.Start(ctx)
	readiness.set(true, "")

	mcpHTTP := mcp.NewStreamableHTTPHandler(func(request *http.Request) *mcp.Server {
		actor, _ := identity.ActorFromContext(request.Context())
		return mcpserver.NewForActor(repository, sshManager, version, logger, policyService, actor)
	}, &mcp.StreamableHTTPOptions{
		Stateless:                    true,
		JSONResponse:                 true,
		Logger:                       logger,
		MaxRequestBodyBytes:          4 << 20,
		PropagateRequestCancellation: true,
	})

	adminToken, mcpToken := accessTokens(cfg)
	allowedNetworks, err := config.ParseAllowedNetworks(cfg.AllowedNetworks)
	if err != nil {
		return err
	}
	web := webui.NewSecure(repository, sshManager, version, webui.SecurityOptions{
		AdminToken: adminToken, MCPToken: mcpToken, AllowedNetworks: allowedNetworks,
		Identity: identityService, SecureCookie: cfg.Mode == config.ModeProduction || cfg.TLSCertFile != "",
		Policy: policyService, ExternalURL: cfg.ExternalURL,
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
