package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infraforge/infraforge/internal/config"
	"github.com/infraforge/infraforge/internal/domain"
	"github.com/infraforge/infraforge/internal/store"
)

func cleanEnvironment(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"INFRAFORGE_MODE", "INFRAFORGE_CONFIG", "INFRAFORGE_DATA_DIR",
		"INFRAFORGE_LISTEN", "INFRAFORGE_EXTERNAL_URL", "INFRAFORGE_LOG_LEVEL",
		"INFRAFORGE_LOG_FORMAT", "INFRAFORGE_TLS_CERT_FILE", "INFRAFORGE_TLS_KEY_FILE",
		"INFRAFORGE_DATABASE_BUSY_TIMEOUT", "INFRAFORGE_SHUTDOWN_TIMEOUT",
		"INFRAFORGE_MIGRATION_MODE", "INFRAFORGE_MASTER_KEY", "INFRAFORGE_API_TOKEN",
		"INFRAFORGE_ADMIN_TOKEN", "INFRAFORGE_MCP_TOKEN", "INFRAFORGE_ALLOWED_NETWORKS",
	} {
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

func TestLiveProbePasswordUsesConfiguredOrSecurePrompt(t *testing.T) {
	called := false
	value, err := liveProbePassword("configured", func() ([]byte, error) { called = true; return []byte("prompted"), nil })
	if err != nil || string(value) != "configured" || called {
		t.Fatalf("value=%q called=%v err=%v", value, called, err)
	}
	clearBytes(value)
}

func TestReadLiveProbePasswordIsBoundedAndTrimsOnlyLineEnding(t *testing.T) {
	value, err := readLiveProbePassword(strings.NewReader("safe validation value\r\n"))
	if err != nil || string(value) != "safe validation value" {
		t.Fatalf("value=%q err=%v", value, err)
	}
	clearBytes(value)
	if _, err := readLiveProbePassword(strings.NewReader(strings.Repeat("x", 4097))); err == nil {
		t.Fatal("oversized password input accepted")
	}
}

func TestConfigCheckAndMigrationCommands(t *testing.T) {
	cleanEnvironment(t)
	dir := t.TempDir()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("c", 32))
	if err := runConfigCommand([]string{"check", "--data-dir", dir}); err != nil {
		t.Fatal(err)
	}
	if err := runMigrationCommand([]string{"status", "--data-dir", dir}); err != nil {
		t.Fatal(err)
	}
	if err := runMigrationCommand([]string{"up", "--data-dir", dir}); err != nil {
		t.Fatal(err)
	}
	path, _ := store.DatabasePath(dir)
	status, err := store.InspectMigrations(context.Background(), path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if status.CurrentVersion != status.LatestVersion || status.CurrentVersion != 13 {
		t.Fatalf("unexpected migration status: %+v", status)
	}
}

func TestManualMigrationModeBlocksInitialization(t *testing.T) {
	cleanEnvironment(t)
	dir := t.TempDir()
	t.Setenv("INFRAFORGE_MASTER_KEY", strings.Repeat("c", 32))
	cfg, err := config.Load([]string{"--data-dir", dir, "--migration-mode", "manual"})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = initialize(context.Background(), cfg)
	if !errors.Is(err, store.ErrMigrationRequired) {
		t.Fatalf("got %v, want ErrMigrationRequired", err)
	}
}

func TestKeyRotateCreatesVerifiedBackupAndUsesReplacementKey(t *testing.T) {
	cleanEnvironment(t)
	ctx := context.Background()
	dir := t.TempDir()
	oldKey := strings.Repeat("e", 32)
	newKey := strings.Repeat("f", 32)
	t.Setenv("INFRAFORGE_MASTER_KEY", oldKey)
	cfg, err := config.Load([]string{"--data-dir", dir})
	if err != nil {
		t.Fatal(err)
	}
	repository, _, cleanup, err := initialize(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	enabled := true
	server, err := repository.CreateServer(ctx, domain.ServerInput{
		Name: "rotate-cli", Host: "127.0.0.1", Username: "infra",
		AuthType: domain.AuthPassword, Password: "preserved-secret", Enabled: &enabled,
	})
	cleanup()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "replacement.key")
	if err := os.WriteFile(keyFile, []byte(newKey), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runKeyCommand([]string{"rotate", "--new-key-file", keyFile, "--data-dir", dir}); err != nil {
		t.Fatal(err)
	}
	backups, err := store.ListBackups(dir)
	if err != nil || len(backups) != 1 || backups[0].IntegrityResult != "ok" {
		t.Fatalf("backups=%+v err=%v", backups, err)
	}
	t.Setenv("INFRAFORGE_MASTER_KEY", newKey)
	repository, _, cleanup, err = initialize(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	secret, err := repository.GetServerSecret(ctx, server.ID)
	if err != nil || secret.Credential != "preserved-secret" {
		t.Fatalf("secret=%q err=%v", secret.Credential, err)
	}
}
