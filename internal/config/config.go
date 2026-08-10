package config

import (
	"crypto/tls"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

const (
	ModeDevelopment = "development"
	ModeProduction  = "production"

	MigrationAuto   = "auto"
	MigrationManual = "manual"
)

type Config struct {
	Mode                    string
	ConfigFile              string
	DataDir                 string
	Listen                  string
	ExternalURL             string
	LogLevel                string
	LogFormat               string
	TLSCertFile             string
	TLSKeyFile              string
	AllowedNetworks         string
	DatabaseBusyTimeout     time.Duration
	ShutdownTimeout         time.Duration
	MetricsInterval         time.Duration
	MigrationMode           string
	ReasoningProvider       string
	ReasoningEndpoint       string
	ReasoningModel          string
	ReasoningTimeout        time.Duration
	ReasoningMaxOutputBytes int
	ReasoningMaxConcurrency int
	ReasoningMaxTokens      int
	ReasoningAPIKeyPresent  bool
	MasterKeyPresent        bool
	AdminTokenPresent       bool
	MCPTokenPresent         bool
	LegacyTokenPresent      bool
}

type fileConfig struct {
	Mode                    string `toml:"mode"`
	DataDir                 string `toml:"data_dir"`
	Listen                  string `toml:"listen"`
	ExternalURL             string `toml:"external_url"`
	LogLevel                string `toml:"log_level"`
	LogFormat               string `toml:"log_format"`
	TLSCertFile             string `toml:"tls_cert_file"`
	TLSKeyFile              string `toml:"tls_key_file"`
	AllowedNetworks         string `toml:"allowed_networks"`
	DatabaseBusyTimeout     string `toml:"database_busy_timeout"`
	ShutdownTimeout         string `toml:"shutdown_timeout"`
	MetricsInterval         string `toml:"metrics_interval"`
	MigrationMode           string `toml:"migration_mode"`
	ReasoningProvider       string `toml:"reasoning_provider"`
	ReasoningEndpoint       string `toml:"reasoning_endpoint"`
	ReasoningModel          string `toml:"reasoning_model"`
	ReasoningTimeout        string `toml:"reasoning_timeout"`
	ReasoningMaxOutputBytes int    `toml:"reasoning_max_output_bytes"`
	ReasoningMaxConcurrency int    `toml:"reasoning_max_concurrency"`
	ReasoningMaxTokens      int    `toml:"reasoning_max_tokens"`
}

type selectors struct {
	configFile         string
	configFileExplicit bool
	dataDir            string
}

func Defaults() Config {
	dataDir := defaultDataDir()
	return Config{
		Mode:                    ModeDevelopment,
		ConfigFile:              filepath.Join(dataDir, "config.toml"),
		DataDir:                 dataDir,
		Listen:                  "127.0.0.1:8741",
		ExternalURL:             "http://127.0.0.1:8741",
		LogLevel:                "info",
		LogFormat:               "text",
		AllowedNetworks:         "127.0.0.0/8,::1/128",
		DatabaseBusyTimeout:     5 * time.Second,
		ShutdownTimeout:         10 * time.Second,
		MetricsInterval:         60 * time.Second,
		MigrationMode:           MigrationAuto,
		ReasoningTimeout:        45 * time.Second,
		ReasoningMaxOutputBytes: 64 * 1024,
		ReasoningMaxConcurrency: 2,
		ReasoningMaxTokens:      2048,
	}
}

func Load(args []string) (Config, error) {
	cfg := Defaults()
	selected, err := scanSelectors(args)
	if err != nil {
		return Config{}, err
	}
	if value := strings.TrimSpace(os.Getenv("INFRAFORGE_DATA_DIR")); value != "" {
		cfg.DataDir = value
	}
	if selected.dataDir != "" {
		cfg.DataDir = selected.dataDir
	}
	if value := strings.TrimSpace(os.Getenv("INFRAFORGE_CONFIG")); value != "" && !selected.configFileExplicit {
		selected.configFile = value
		selected.configFileExplicit = true
	}
	if selected.configFile == "" {
		selected.configFile = filepath.Join(cfg.DataDir, "config.toml")
	}
	cfg.ConfigFile = selected.configFile

	externalSpecified := false
	if err := applyFile(&cfg, selected.configFile, selected.configFileExplicit, &externalSpecified); err != nil {
		return Config{}, err
	}
	if err := applyEnvironment(&cfg, &externalSpecified); err != nil {
		return Config{}, err
	}
	if err := applyFlags(&cfg, args, &externalSpecified); err != nil {
		return Config{}, err
	}
	if !externalSpecified {
		cfg.ExternalURL = defaultExternalURL(cfg.Listen)
	}
	cfg.MasterKeyPresent = strings.TrimSpace(os.Getenv("INFRAFORGE_MASTER_KEY")) != ""
	cfg.AdminTokenPresent = strings.TrimSpace(os.Getenv("INFRAFORGE_ADMIN_TOKEN")) != ""
	cfg.MCPTokenPresent = strings.TrimSpace(os.Getenv("INFRAFORGE_MCP_TOKEN")) != ""
	cfg.LegacyTokenPresent = strings.TrimSpace(os.Getenv("INFRAFORGE_API_TOKEN")) != ""
	cfg.ReasoningAPIKeyPresent = strings.TrimSpace(os.Getenv("INFRAFORGE_REASONING_API_KEY")) != ""
	if err := normalize(&cfg); err != nil {
		return Config{}, err
	}
	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func Validate(cfg Config) error {
	if cfg.Mode != ModeDevelopment && cfg.Mode != ModeProduction {
		return fmt.Errorf("mode must be %q or %q", ModeDevelopment, ModeProduction)
	}
	switch cfg.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		return errors.New("log_level must be debug, info, warn, or error")
	}
	if cfg.LogFormat != "text" && cfg.LogFormat != "json" {
		return errors.New("log_format must be text or json")
	}
	if cfg.MigrationMode != MigrationAuto && cfg.MigrationMode != MigrationManual {
		return errors.New("migration_mode must be auto or manual")
	}
	if cfg.DatabaseBusyTimeout < 100*time.Millisecond || cfg.DatabaseBusyTimeout > time.Minute {
		return errors.New("database_busy_timeout must be between 100ms and 1m")
	}
	if cfg.ShutdownTimeout < time.Second || cfg.ShutdownTimeout > 5*time.Minute {
		return errors.New("shutdown_timeout must be between 1s and 5m")
	}
	if cfg.MetricsInterval < 10*time.Second || cfg.MetricsInterval > 24*time.Hour {
		return errors.New("metrics_interval must be between 10s and 24h")
	}
	if cfg.ReasoningProvider != "" && cfg.ReasoningProvider != "openai_compatible" {
		return errors.New("reasoning_provider must be empty or openai_compatible")
	}
	if cfg.ReasoningProvider != "" {
		if cfg.ReasoningEndpoint == "" || cfg.ReasoningModel == "" || !cfg.ReasoningAPIKeyPresent {
			return errors.New("configured reasoning provider requires endpoint, model, and INFRAFORGE_REASONING_API_KEY")
		}
		if cfg.ReasoningTimeout < time.Second || cfg.ReasoningTimeout > 2*time.Minute || cfg.ReasoningMaxOutputBytes < 1024 || cfg.ReasoningMaxOutputBytes > 65536 || cfg.ReasoningMaxConcurrency < 1 || cfg.ReasoningMaxConcurrency > 16 || cfg.ReasoningMaxTokens < 128 || cfg.ReasoningMaxTokens > 8192 {
			return errors.New("reasoning provider bounds are invalid")
		}
		endpoint, err := url.Parse(cfg.ReasoningEndpoint)
		if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || net.ParseIP(endpoint.Hostname()) != nil {
			return errors.New("reasoning_endpoint must be an absolute public-hostname HTTPS URL without credentials, query, or fragment")
		}
	} else if cfg.ReasoningEndpoint != "" || cfg.ReasoningModel != "" || cfg.ReasoningAPIKeyPresent {
		return errors.New("reasoning provider settings require reasoning_provider")
	}
	host, port, err := net.SplitHostPort(cfg.Listen)
	if err != nil || port == "" {
		return errors.New("listen must be a valid host:port address")
	}
	if parsedPort, parseErr := strconv.Atoi(port); parseErr != nil || parsedPort < 1 || parsedPort > 65535 {
		return errors.New("listen port must be between 1 and 65535")
	}
	parsedURL, err := url.Parse(cfg.ExternalURL)
	if err != nil || parsedURL.Host == "" || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") {
		return errors.New("external_url must be an absolute HTTP or HTTPS URL")
	}
	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		return errors.New("tls_cert_file and tls_key_file must be configured together")
	}
	if cfg.Mode == ModeDevelopment && !isLoopbackHost(host) {
		return errors.New("development mode must listen on a loopback address")
	}
	if cfg.Mode == ModeProduction {
		if !cfg.MasterKeyPresent {
			return errors.New("production mode requires INFRAFORGE_MASTER_KEY")
		}
		if cfg.AdminTokenPresent && cfg.MCPTokenPresent &&
			os.Getenv("INFRAFORGE_ADMIN_TOKEN") == os.Getenv("INFRAFORGE_MCP_TOKEN") {
			return errors.New("INFRAFORGE_ADMIN_TOKEN and INFRAFORGE_MCP_TOKEN must be different in production")
		}
		if parsedURL.Scheme != "https" {
			return errors.New("production external_url must use HTTPS")
		}
	}
	if (cfg.AdminTokenPresent || cfg.MCPTokenPresent) &&
		(!cfg.AdminTokenPresent || !cfg.MCPTokenPresent) {
		return errors.New("INFRAFORGE_ADMIN_TOKEN and INFRAFORGE_MCP_TOKEN must be configured together")
	}
	for name, value := range map[string]string{
		"INFRAFORGE_ADMIN_TOKEN": os.Getenv("INFRAFORGE_ADMIN_TOKEN"),
		"INFRAFORGE_MCP_TOKEN":   os.Getenv("INFRAFORGE_MCP_TOKEN"),
		"INFRAFORGE_API_TOKEN":   os.Getenv("INFRAFORGE_API_TOKEN"),
	} {
		if strings.TrimSpace(value) != "" {
			if err := validateAccessToken(name, value); err != nil {
				return err
			}
		}
	}
	prefixes, err := ParseAllowedNetworks(cfg.AllowedNetworks)
	if err != nil {
		return err
	}
	if cfg.Mode == ModeProduction {
		for _, prefix := range prefixes {
			if prefix.Bits() == 0 {
				return errors.New("allowed_networks cannot permit the entire internet in production")
			}
		}
	}
	if !isLoopbackHost(host) && (cfg.TLSCertFile == "" || cfg.TLSKeyFile == "") {
		return errors.New("non-loopback listeners require tls_cert_file and tls_key_file")
	}
	for name, path := range map[string]string{
		"tls_cert_file": cfg.TLSCertFile,
		"tls_key_file":  cfg.TLSKeyFile,
	} {
		if path == "" {
			continue
		}
		info, statErr := os.Stat(path)
		if statErr != nil {
			return fmt.Errorf("%s is not accessible: %w", name, statErr)
		}
		if info.IsDir() {
			return fmt.Errorf("%s must name a file", name)
		}
	}
	if cfg.TLSCertFile != "" {
		if _, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile); err != nil {
			return fmt.Errorf("tls_cert_file and tls_key_file must contain a valid matching certificate and key: %w", err)
		}
	}
	if cfg.MasterKeyPresent {
		if err := validateMasterKey(os.Getenv("INFRAFORGE_MASTER_KEY")); err != nil {
			return err
		}
	}
	return nil
}

func Render(cfg Config) string {
	masterKey := "not configured"
	if cfg.MasterKeyPresent {
		masterKey = "[REDACTED]"
	} else if _, err := os.Stat(filepath.Join(cfg.DataDir, "master.key")); err == nil {
		masterKey = "[REDACTED]"
	}
	adminToken := "not configured"
	mcpToken := "not configured"
	if cfg.AdminTokenPresent || cfg.LegacyTokenPresent {
		adminToken = "[REDACTED]"
	}
	if cfg.MCPTokenPresent || cfg.LegacyTokenPresent {
		mcpToken = "[REDACTED]"
	}
	return fmt.Sprintf(`mode = %q
config_file = %q
data_dir = %q
listen = %q
external_url = %q
log_level = %q
log_format = %q
tls_cert_file = %q
tls_key_file = %q
allowed_networks = %q
database_busy_timeout = %q
shutdown_timeout = %q
metrics_interval = %q
migration_mode = %q
reasoning_provider = %q
reasoning_endpoint = %q
reasoning_model = %q
reasoning_timeout = %q
reasoning_max_output_bytes = %d
reasoning_max_concurrency = %d
reasoning_max_tokens = %d
reasoning_api_key = %q
master_key = %q
admin_token = %q
mcp_token = %q
`,
		cfg.Mode, cfg.ConfigFile, cfg.DataDir, cfg.Listen, cfg.ExternalURL,
		cfg.LogLevel, cfg.LogFormat, cfg.TLSCertFile, cfg.TLSKeyFile,
		cfg.AllowedNetworks, cfg.DatabaseBusyTimeout.String(), cfg.ShutdownTimeout.String(), cfg.MetricsInterval.String(),
		cfg.MigrationMode, cfg.ReasoningProvider, cfg.ReasoningEndpoint, cfg.ReasoningModel,
		cfg.ReasoningTimeout.String(), cfg.ReasoningMaxOutputBytes, cfg.ReasoningMaxConcurrency,
		cfg.ReasoningMaxTokens, map[bool]string{true: "[REDACTED]", false: "not configured"}[cfg.ReasoningAPIKeyPresent],
		masterKey, adminToken, mcpToken)
}

func applyFile(cfg *Config, path string, explicit bool, externalSpecified *bool) error {
	var file fileConfig
	metadata, err := toml.DecodeFile(path, &file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !explicit {
			return nil
		}
		return fmt.Errorf("load config file %s: %w", path, err)
	}
	if undecoded := metadata.Undecoded(); len(undecoded) > 0 {
		key := undecoded[0].String()
		if isSecretName(key) {
			return fmt.Errorf("secret setting %q is not allowed in the config file", key)
		}
		return fmt.Errorf("unknown config setting %q", key)
	}
	if metadata.IsDefined("mode") {
		cfg.Mode = strings.TrimSpace(file.Mode)
	}
	if metadata.IsDefined("data_dir") && strings.TrimSpace(file.DataDir) != "" {
		cfg.DataDir = file.DataDir
	}
	if metadata.IsDefined("listen") {
		cfg.Listen = strings.TrimSpace(file.Listen)
	}
	if metadata.IsDefined("external_url") {
		cfg.ExternalURL = strings.TrimSpace(file.ExternalURL)
		*externalSpecified = true
	}
	if metadata.IsDefined("log_level") {
		cfg.LogLevel = strings.TrimSpace(file.LogLevel)
	}
	if metadata.IsDefined("log_format") {
		cfg.LogFormat = strings.TrimSpace(file.LogFormat)
	}
	if metadata.IsDefined("tls_cert_file") {
		cfg.TLSCertFile = strings.TrimSpace(file.TLSCertFile)
	}
	if metadata.IsDefined("tls_key_file") {
		cfg.TLSKeyFile = strings.TrimSpace(file.TLSKeyFile)
	}
	if metadata.IsDefined("allowed_networks") {
		cfg.AllowedNetworks = strings.TrimSpace(file.AllowedNetworks)
	}
	if metadata.IsDefined("migration_mode") {
		cfg.MigrationMode = strings.TrimSpace(file.MigrationMode)
	}
	if metadata.IsDefined("reasoning_provider") {
		cfg.ReasoningProvider = strings.TrimSpace(file.ReasoningProvider)
	}
	if metadata.IsDefined("reasoning_endpoint") {
		cfg.ReasoningEndpoint = strings.TrimSpace(file.ReasoningEndpoint)
	}
	if metadata.IsDefined("reasoning_model") {
		cfg.ReasoningModel = strings.TrimSpace(file.ReasoningModel)
	}
	if metadata.IsDefined("reasoning_max_output_bytes") {
		cfg.ReasoningMaxOutputBytes = file.ReasoningMaxOutputBytes
	}
	if metadata.IsDefined("reasoning_max_concurrency") {
		cfg.ReasoningMaxConcurrency = file.ReasoningMaxConcurrency
	}
	if metadata.IsDefined("reasoning_max_tokens") {
		cfg.ReasoningMaxTokens = file.ReasoningMaxTokens
	}
	if metadata.IsDefined("reasoning_timeout") {
		cfg.ReasoningTimeout, err = parseDuration("reasoning_timeout", file.ReasoningTimeout)
		if err != nil {
			return err
		}
	}
	if metadata.IsDefined("database_busy_timeout") {
		cfg.DatabaseBusyTimeout, err = parseDuration("database_busy_timeout", file.DatabaseBusyTimeout)
		if err != nil {
			return err
		}
	}
	if metadata.IsDefined("shutdown_timeout") {
		cfg.ShutdownTimeout, err = parseDuration("shutdown_timeout", file.ShutdownTimeout)
		if err != nil {
			return err
		}
	}
	if metadata.IsDefined("metrics_interval") {
		cfg.MetricsInterval, err = parseDuration("metrics_interval", file.MetricsInterval)
		if err != nil {
			return err
		}
	}
	return nil
}

func applyEnvironment(cfg *Config, externalSpecified *bool) error {
	setString := func(name string, target *string) {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			*target = value
		}
	}
	setString("INFRAFORGE_MODE", &cfg.Mode)
	setString("INFRAFORGE_DATA_DIR", &cfg.DataDir)
	setString("INFRAFORGE_LISTEN", &cfg.Listen)
	if value := strings.TrimSpace(os.Getenv("INFRAFORGE_EXTERNAL_URL")); value != "" {
		cfg.ExternalURL = value
		*externalSpecified = true
	}
	setString("INFRAFORGE_LOG_LEVEL", &cfg.LogLevel)
	setString("INFRAFORGE_LOG_FORMAT", &cfg.LogFormat)
	setString("INFRAFORGE_TLS_CERT_FILE", &cfg.TLSCertFile)
	setString("INFRAFORGE_TLS_KEY_FILE", &cfg.TLSKeyFile)
	setString("INFRAFORGE_ALLOWED_NETWORKS", &cfg.AllowedNetworks)
	setString("INFRAFORGE_MIGRATION_MODE", &cfg.MigrationMode)
	setString("INFRAFORGE_REASONING_PROVIDER", &cfg.ReasoningProvider)
	setString("INFRAFORGE_REASONING_ENDPOINT", &cfg.ReasoningEndpoint)
	setString("INFRAFORGE_REASONING_MODEL", &cfg.ReasoningModel)
	if value := strings.TrimSpace(os.Getenv("INFRAFORGE_REASONING_TIMEOUT")); value != "" {
		duration, err := parseDuration("INFRAFORGE_REASONING_TIMEOUT", value)
		if err != nil {
			return err
		}
		cfg.ReasoningTimeout = duration
	}
	for name, target := range map[string]*int{"INFRAFORGE_REASONING_MAX_OUTPUT_BYTES": &cfg.ReasoningMaxOutputBytes, "INFRAFORGE_REASONING_MAX_CONCURRENCY": &cfg.ReasoningMaxConcurrency, "INFRAFORGE_REASONING_MAX_TOKENS": &cfg.ReasoningMaxTokens} {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			parsed, err := strconv.Atoi(value)
			if err != nil {
				return fmt.Errorf("%s must be an integer", name)
			}
			*target = parsed
		}
	}
	if value := strings.TrimSpace(os.Getenv("INFRAFORGE_DATABASE_BUSY_TIMEOUT")); value != "" {
		duration, err := parseDuration("INFRAFORGE_DATABASE_BUSY_TIMEOUT", value)
		if err != nil {
			return err
		}
		cfg.DatabaseBusyTimeout = duration
	}
	if value := strings.TrimSpace(os.Getenv("INFRAFORGE_SHUTDOWN_TIMEOUT")); value != "" {
		duration, err := parseDuration("INFRAFORGE_SHUTDOWN_TIMEOUT", value)
		if err != nil {
			return err
		}
		cfg.ShutdownTimeout = duration
	}
	if value := strings.TrimSpace(os.Getenv("INFRAFORGE_METRICS_INTERVAL")); value != "" {
		duration, err := parseDuration("INFRAFORGE_METRICS_INTERVAL", value)
		if err != nil {
			return err
		}
		cfg.MetricsInterval = duration
	}
	return nil
}

func applyFlags(cfg *Config, args []string, externalSpecified *bool) error {
	flags := flag.NewFlagSet("infraforge", flag.ContinueOnError)
	flags.SetOutput(os.Stderr)
	flags.StringVar(&cfg.ConfigFile, "config", cfg.ConfigFile, "TOML configuration file")
	flags.StringVar(&cfg.Mode, "mode", cfg.Mode, "development or production")
	flags.StringVar(&cfg.DataDir, "data-dir", cfg.DataDir, "data directory")
	flags.StringVar(&cfg.Listen, "listen", cfg.Listen, "HTTP listen address")
	flags.StringVar(&cfg.ExternalURL, "external-url", cfg.ExternalURL, "public service URL")
	flags.StringVar(&cfg.LogLevel, "log-level", cfg.LogLevel, "debug, info, warn, or error")
	flags.StringVar(&cfg.LogFormat, "log-format", cfg.LogFormat, "text or json")
	flags.StringVar(&cfg.TLSCertFile, "tls-cert-file", cfg.TLSCertFile, "TLS certificate path")
	flags.StringVar(&cfg.TLSKeyFile, "tls-key-file", cfg.TLSKeyFile, "TLS private key path")
	flags.StringVar(&cfg.AllowedNetworks, "allowed-networks", cfg.AllowedNetworks, "comma-separated client CIDRs")
	flags.DurationVar(&cfg.DatabaseBusyTimeout, "database-busy-timeout", cfg.DatabaseBusyTimeout, "SQLite busy timeout")
	flags.DurationVar(&cfg.ShutdownTimeout, "shutdown-timeout", cfg.ShutdownTimeout, "graceful shutdown timeout")
	flags.DurationVar(&cfg.MetricsInterval, "metrics-interval", cfg.MetricsInterval, "background metrics collection interval")
	flags.StringVar(&cfg.MigrationMode, "migration-mode", cfg.MigrationMode, "auto or manual")
	flags.StringVar(&cfg.ReasoningProvider, "reasoning-provider", cfg.ReasoningProvider, "empty or openai_compatible")
	flags.StringVar(&cfg.ReasoningEndpoint, "reasoning-endpoint", cfg.ReasoningEndpoint, "HTTPS reasoning provider endpoint")
	flags.StringVar(&cfg.ReasoningModel, "reasoning-model", cfg.ReasoningModel, "reasoning provider model")
	flags.DurationVar(&cfg.ReasoningTimeout, "reasoning-timeout", cfg.ReasoningTimeout, "reasoning provider request timeout")
	flags.IntVar(&cfg.ReasoningMaxOutputBytes, "reasoning-max-output-bytes", cfg.ReasoningMaxOutputBytes, "maximum provider response bytes")
	flags.IntVar(&cfg.ReasoningMaxConcurrency, "reasoning-max-concurrency", cfg.ReasoningMaxConcurrency, "maximum concurrent provider calls")
	flags.IntVar(&cfg.ReasoningMaxTokens, "reasoning-max-tokens", cfg.ReasoningMaxTokens, "maximum provider output tokens")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	flags.Visit(func(f *flag.Flag) {
		if f.Name == "external-url" {
			*externalSpecified = true
		}
	})
	return nil
}

func scanSelectors(args []string) (selectors, error) {
	var selected selectors
	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch {
		case arg == "--config":
			index++
			if index >= len(args) {
				return selectors{}, errors.New("--config requires a value")
			}
			selected.configFile = args[index]
			selected.configFileExplicit = true
		case strings.HasPrefix(arg, "--config="):
			selected.configFile = strings.TrimPrefix(arg, "--config=")
			selected.configFileExplicit = true
		case arg == "--data-dir":
			index++
			if index >= len(args) {
				return selectors{}, errors.New("--data-dir requires a value")
			}
			selected.dataDir = args[index]
		case strings.HasPrefix(arg, "--data-dir="):
			selected.dataDir = strings.TrimPrefix(arg, "--data-dir=")
		}
	}
	return selected, nil
}

func normalize(cfg *Config) error {
	var err error
	cfg.ConfigFile, err = absolute(cfg.ConfigFile)
	if err != nil {
		return fmt.Errorf("resolve config path: %w", err)
	}
	cfg.DataDir, err = absolute(cfg.DataDir)
	if err != nil {
		return fmt.Errorf("resolve data_dir: %w", err)
	}
	if cfg.TLSCertFile != "" {
		cfg.TLSCertFile, err = absolute(cfg.TLSCertFile)
		if err != nil {
			return fmt.Errorf("resolve tls_cert_file: %w", err)
		}
	}
	if cfg.TLSKeyFile != "" {
		cfg.TLSKeyFile, err = absolute(cfg.TLSKeyFile)
		if err != nil {
			return fmt.Errorf("resolve tls_key_file: %w", err)
		}
	}
	cfg.Mode = strings.ToLower(strings.TrimSpace(cfg.Mode))
	cfg.LogLevel = strings.ToLower(strings.TrimSpace(cfg.LogLevel))
	cfg.LogFormat = strings.ToLower(strings.TrimSpace(cfg.LogFormat))
	cfg.MigrationMode = strings.ToLower(strings.TrimSpace(cfg.MigrationMode))
	cfg.ReasoningProvider = strings.ToLower(strings.TrimSpace(cfg.ReasoningProvider))
	cfg.ReasoningEndpoint = strings.TrimSpace(cfg.ReasoningEndpoint)
	cfg.ReasoningModel = strings.TrimSpace(cfg.ReasoningModel)
	prefixes, err := ParseAllowedNetworks(cfg.AllowedNetworks)
	if err != nil {
		return err
	}
	normalizedPrefixes := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		normalizedPrefixes = append(normalizedPrefixes, prefix.String())
	}
	cfg.AllowedNetworks = strings.Join(normalizedPrefixes, ",")
	cfg.ExternalURL = strings.TrimRight(strings.TrimSpace(cfg.ExternalURL), "/")
	return nil
}

func defaultDataDir() string {
	configDir, err := os.UserConfigDir()
	if err != nil {
		return ".infraforge"
	}
	return filepath.Join(configDir, "InfraForge")
}

func defaultExternalURL(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://127.0.0.1:8741"
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "localhost"
	}
	return "http://" + net.JoinHostPort(host, port)
}

func isLoopbackHost(host string) bool {
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func absolute(value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", errors.New("path cannot be empty")
	}
	return filepath.Abs(filepath.Clean(value))
}

func parseDuration(name, value string) (time.Duration, error) {
	duration, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil {
		return 0, fmt.Errorf("%s must be a valid duration: %w", name, err)
	}
	return duration, nil
}

func validateMasterKey(value string) error {
	value = strings.TrimSpace(value)
	if len(value) == 32 {
		return nil
	}
	decoded, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(decoded) != 32 {
		return errors.New("INFRAFORGE_MASTER_KEY must be exactly 32 raw bytes or base64 for 32 bytes")
	}
	return nil
}

func validateAccessToken(name, value string) error {
	if value != strings.TrimSpace(value) {
		return fmt.Errorf("%s must not have leading or trailing whitespace", name)
	}
	if len(value) < 32 {
		return fmt.Errorf("%s must contain at least 32 characters", name)
	}
	if len(value) > 4096 {
		return fmt.Errorf("%s is too long", name)
	}
	for _, character := range value {
		if character < 0x21 || character == 0x7f {
			return fmt.Errorf("%s must not contain whitespace or control characters", name)
		}
	}
	return nil
}

func ParseAllowedNetworks(value string) ([]netip.Prefix, error) {
	parts := strings.Split(value, ",")
	result := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(part)
		if err != nil {
			return nil, fmt.Errorf("allowed_networks contains invalid CIDR %q", part)
		}
		result = append(result, prefix.Masked())
	}
	if len(result) == 0 {
		return nil, errors.New("allowed_networks must contain at least one CIDR")
	}
	return result, nil
}

func isSecretName(name string) bool {
	name = strings.ToLower(name)
	return strings.Contains(name, "master_key") ||
		strings.Contains(name, "api_token") ||
		strings.Contains(name, "password") ||
		strings.Contains(name, "secret")
}
