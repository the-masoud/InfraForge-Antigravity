package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var configEnvironment = []string{
	"INFRAFORGE_MODE",
	"INFRAFORGE_CONFIG",
	"INFRAFORGE_DATA_DIR",
	"INFRAFORGE_LISTEN",
	"INFRAFORGE_EXTERNAL_URL",
	"INFRAFORGE_LOG_LEVEL",
	"INFRAFORGE_LOG_FORMAT",
	"INFRAFORGE_TLS_CERT_FILE",
	"INFRAFORGE_TLS_KEY_FILE",
	"INFRAFORGE_DATABASE_BUSY_TIMEOUT",
	"INFRAFORGE_SHUTDOWN_TIMEOUT",
	"INFRAFORGE_METRICS_INTERVAL",
	"INFRAFORGE_MIGRATION_MODE",
	"INFRAFORGE_MASTER_KEY",
	"INFRAFORGE_ADMIN_TOKEN",
	"INFRAFORGE_MCP_TOKEN",
	"INFRAFORGE_API_TOKEN",
	"INFRAFORGE_ALLOWED_NETWORKS",
}

func TestMetricsIntervalConfiguration(t *testing.T) {
	clearConfigEnvironment(t)
	if got := Defaults().MetricsInterval; got != time.Minute {
		t.Fatalf("default metrics interval = %v, want 1m", got)
	}

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte(`metrics_interval = "2m"`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRAFORGE_CONFIG", configPath)
	t.Setenv("INFRAFORGE_METRICS_INTERVAL", "3m")

	cfg, err := Load([]string{"--data-dir", dir, "--metrics-interval", "4m"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.MetricsInterval != 4*time.Minute {
		t.Fatalf("CLI metrics interval = %v, want 4m", cfg.MetricsInterval)
	}

	if _, err := Load([]string{"--data-dir", dir, "--metrics-interval", "5s"}); err == nil ||
		!strings.Contains(err.Error(), "metrics_interval") {
		t.Fatalf("expected bounded metrics_interval error, got %v", err)
	}
}

func clearConfigEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range configEnvironment {
		value, present := os.LookupEnv(name)
		_ = os.Unsetenv(name)
		t.Cleanup(func() {
			if present {
				_ = os.Setenv(name, value)
			} else {
				_ = os.Unsetenv(name)
			}
		})
	}
}

func TestLoadPrecedence(t *testing.T) {
	clearConfigEnvironment(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(configPath, []byte(`
mode = "development"
data_dir = "from-file"
listen = "127.0.0.1:9100"
log_level = "warn"
database_busy_timeout = "3s"
`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRAFORGE_CONFIG", configPath)
	t.Setenv("INFRAFORGE_LISTEN", "127.0.0.1:9200")
	t.Setenv("INFRAFORGE_LOG_LEVEL", "error")

	cfg, err := Load([]string{
		"--listen", "127.0.0.1:9300",
		"--log-level", "debug",
		"--data-dir", filepath.Join(dir, "from-cli"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "127.0.0.1:9300" || cfg.LogLevel != "debug" {
		t.Fatalf("CLI did not win precedence: %+v", cfg)
	}
	if cfg.DatabaseBusyTimeout != 3*time.Second {
		t.Fatalf("file duration was not loaded: %v", cfg.DatabaseBusyTimeout)
	}
	if cfg.ExternalURL != "http://127.0.0.1:9300" {
		t.Fatalf("derived external URL = %q", cfg.ExternalURL)
	}
	if cfg.DataDir != filepath.Join(dir, "from-cli") {
		t.Fatalf("data dir = %q", cfg.DataDir)
	}
}

func TestCLIConfigSelectorWinsEnvironment(t *testing.T) {
	clearConfigEnvironment(t)
	dir := t.TempDir()
	envPath := filepath.Join(dir, "env.toml")
	cliPath := filepath.Join(dir, "cli.toml")
	if err := os.WriteFile(envPath, []byte(`log_level = "error"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cliPath, []byte(`log_level = "debug"`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("INFRAFORGE_CONFIG", envPath)
	cfg, err := Load([]string{"--config", cliPath, "--data-dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.LogLevel != "debug" {
		t.Fatalf("CLI config did not win: %q", cfg.LogLevel)
	}
}

func TestRejectSecretAndUnknownConfigSettings(t *testing.T) {
	clearConfigEnvironment(t)
	for _, test := range []struct {
		name    string
		content string
		match   string
	}{
		{"secret", `master_key = "must-not-be-here"`, "secret setting"},
		{"unknown", `mystery = "value"`, "unknown config setting"},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "config.toml")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load([]string{"--config", path, "--data-dir", dir})
			if err == nil || !strings.Contains(err.Error(), test.match) {
				t.Fatalf("got %v, want error containing %q", err, test.match)
			}
		})
	}
}

func TestProductionValidation(t *testing.T) {
	clearConfigEnvironment(t)
	dir := t.TempDir()
	cert := filepath.Join(dir, "server.crt")
	key := filepath.Join(dir, "server.key")
	writeTestCertificate(t, cert, key)
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("k", 32))
	t.Setenv("INFRAFORGE_ADMIN_TOKEN", strings.Repeat("a", 40))
	t.Setenv("INFRAFORGE_MCP_TOKEN", strings.Repeat("b", 40))
	cfg, err := Load([]string{
		"--mode", "production",
		"--data-dir", dir,
		"--listen", "0.0.0.0:9443",
		"--external-url", "https://infraforge.example.test",
		"--tls-cert-file", cert,
		"--tls-key-file", key,
		"--allowed-networks", "10.0.0.0/8",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.MasterKeyPresent || cfg.Mode != ModeProduction {
		t.Fatalf("unexpected production config: %+v", cfg)
	}
}

func TestProductionRejectsSharedTokensAndOpenNetworks(t *testing.T) {
	clearConfigEnvironment(t)
	dir := t.TempDir()
	cert := filepath.Join(dir, "server.crt")
	key := filepath.Join(dir, "server.key")
	writeTestCertificate(t, cert, key)
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("k", 32))
	t.Setenv("INFRAFORGE_ADMIN_TOKEN", strings.Repeat("a", 40))
	t.Setenv("INFRAFORGE_MCP_TOKEN", strings.Repeat("a", 40))
	baseArgs := []string{
		"--mode", "production",
		"--data-dir", dir,
		"--listen", "0.0.0.0:9443",
		"--external-url", "https://infraforge.example.test",
		"--tls-cert-file", cert,
		"--tls-key-file", key,
	}
	if _, err := Load(baseArgs); err == nil || !strings.Contains(err.Error(), "must be different") {
		t.Fatalf("expected shared-token rejection, got %v", err)
	}
	t.Setenv("INFRAFORGE_MCP_TOKEN", strings.Repeat("m", 40))
	if _, err := Load(append(baseArgs, "--allowed-networks", "0.0.0.0/0")); err == nil ||
		!strings.Contains(err.Error(), "entire internet") {
		t.Fatalf("expected open-network rejection, got %v", err)
	}
}

func TestValidationFailures(t *testing.T) {
	clearConfigEnvironment(t)
	dir := t.TempDir()
	tests := []struct {
		name  string
		args  []string
		env   map[string]string
		match string
	}{
		{"development network bind", []string{"--data-dir", dir, "--listen", "0.0.0.0:8741"}, nil, "loopback"},
		{"production key", []string{"--mode", "production", "--data-dir", dir, "--external-url", "https://example.test"}, nil, "MASTER_KEY"},
		{"duration bound", []string{"--data-dir", dir, "--shutdown-timeout", "200ms"}, nil, "shutdown_timeout"},
		{"invalid migration mode", []string{"--data-dir", dir, "--migration-mode", "sometimes"}, nil, "migration_mode"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			for name, value := range test.env {
				t.Setenv(name, value)
			}
			_, err := Load(test.args)
			if err == nil || !strings.Contains(err.Error(), test.match) {
				t.Fatalf("got %v, want %q", err, test.match)
			}
		})
	}
}

func TestRenderRedactsMasterKey(t *testing.T) {
	clearConfigEnvironment(t)
	dir := t.TempDir()
	secret := strings.Repeat("z", 32)
	t.Setenv("INFRAFORGE_MASTER_KEY", secret)
	t.Setenv("INFRAFORGE_ADMIN_TOKEN", strings.Repeat("a", 40))
	t.Setenv("INFRAFORGE_MCP_TOKEN", strings.Repeat("b", 40))
	cfg, err := Load([]string{"--data-dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	rendered := Render(cfg)
	if strings.Contains(rendered, secret) ||
		strings.Contains(rendered, strings.Repeat("a", 40)) ||
		strings.Contains(rendered, strings.Repeat("b", 40)) ||
		strings.Count(rendered, "[REDACTED]") != 3 {
		t.Fatalf("render did not redact the key: %s", rendered)
	}
}

func TestRenderRedactsReasoningAPIKey(t *testing.T) {
	clearConfigEnvironment(t)
	dir := t.TempDir()
	secret := "provider-secret-never-rendered"
	t.Setenv("INFRAFORGE_REASONING_API_KEY", secret)
	t.Setenv("INFRAFORGE_REASONING_PROVIDER", "openai_compatible")
	t.Setenv("INFRAFORGE_REASONING_ENDPOINT", "https://api.example.com/v1/chat/completions")
	t.Setenv("INFRAFORGE_REASONING_MODEL", "test-model")
	cfg, err := Load([]string{"--data-dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	rendered := Render(cfg)
	if strings.Contains(rendered, secret) || !strings.Contains(rendered, `reasoning_api_key = "[REDACTED]"`) {
		t.Fatalf("reasoning secret was not safely redacted: %s", rendered)
	}
}

func TestReasoningSecretCannotBeStoredInTOML(t *testing.T) {
	clearConfigEnvironment(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(path, []byte("reasoning_api_key = \"must-not-load\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load([]string{"--config", path, "--data-dir", dir}); err == nil || !strings.Contains(err.Error(), "unknown config setting") {
		t.Fatalf("secret TOML field error=%v", err)
	}
}

func TestExplicitMissingConfigFails(t *testing.T) {
	clearConfigEnvironment(t)
	_, err := Load([]string{"--config", filepath.Join(t.TempDir(), "missing.toml")})
	if err == nil {
		t.Fatal("expected missing explicit config file to fail")
	}
}

func TestPathNormalization(t *testing.T) {
	clearConfigEnvironment(t)
	cfg, err := Load([]string{"--data-dir", filepath.Join(".", "relative-data")})
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(cfg.DataDir) || !filepath.IsAbs(cfg.ConfigFile) {
		t.Fatalf("paths were not normalized: data=%q config=%q", cfg.DataDir, cfg.ConfigFile)
	}
}

func TestAuthenticationAndNetworkValidation(t *testing.T) {
	clearConfigEnvironment(t)
	dir := t.TempDir()
	t.Setenv("INFRAFORGE_ADMIN_TOKEN", "short")
	t.Setenv("INFRAFORGE_MCP_TOKEN", strings.Repeat("m", 40))
	if _, err := Load([]string{"--data-dir", dir}); err == nil ||
		!strings.Contains(err.Error(), "INFRAFORGE_ADMIN_TOKEN") {
		t.Fatalf("expected short admin token error, got %v", err)
	}

	t.Setenv("INFRAFORGE_ADMIN_TOKEN", strings.Repeat("a", 40))
	t.Setenv("INFRAFORGE_ALLOWED_NETWORKS", "not-a-cidr")
	if _, err := Load([]string{"--data-dir", dir}); err == nil ||
		!strings.Contains(err.Error(), "allowed_networks") {
		t.Fatalf("expected network error, got %v", err)
	}
}

func writeTestCertificate(t *testing.T, certPath, keyPath string) {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "infraforge.test"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"infraforge.test"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privateDER})
	if err := os.WriteFile(certPath, certificatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, privatePEM, 0o600); err != nil {
		t.Fatal(err)
	}
}
